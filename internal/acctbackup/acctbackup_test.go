package acctbackup

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// ---------- helpers ----------

type ent struct {
	name, body, link string
	typ              byte
	mode             int64
}

func file(name, body string) ent { return ent{name: name, body: body, typ: tar.TypeReg, mode: 0o644} }
func dir(name string) ent        { return ent{name: name, typ: tar.TypeDir, mode: 0o755} }
func link(name, to string) ent   { return ent{name: name, link: to, typ: tar.TypeSymlink, mode: 0o777} }

func mkTar(t *testing.T, entries ...ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: e.mode, Size: int64(len(e.body)), Linkname: e.link, ModTime: time.Unix(1700000000, 0), Uid: 1001, Gid: 1001}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func gz(t *testing.T, b []byte) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return buf.Bytes()
}

func zst(t *testing.T, b []byte) []byte {
	w, _ := zstd.NewWriter(nil)
	return w.EncodeAll(b, nil)
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, body := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			rel, _ := filepath.Rel(root, p)
			b, _ := os.ReadFile(p)
			out[filepath.ToSlash(rel)] = string(b)
		}
		return nil
	})
	return out
}

func readInto(t *testing.T, archive []byte, product Product) (*ReadResult, string, string) {
	t.Helper()
	home, dumps := t.TempDir(), t.TempDir()
	sink, err := NewSink(home, dumps)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	res, err := Read(bytes.NewReader(archive), ReadOptions{Product: product, Sink: sink})
	if err != nil {
		t.Fatalf("read %s: %v", product, err)
	}
	return res, home, dumps
}

func testCert(t *testing.T, names ...string) (string, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

// Maildir names carry ":2,S" on Linux; Windows cannot store ':' in names.
var mdName = func() string {
	if runtime.GOOS == "windows" {
		return "1700.M1.host_2,S"
	}
	return "1700.M1.host:2,S"
}()

const (
	sha512Hash = "$6$rounds=5000$saltsaltsaltsalt$Qz1DlU2sYc3bZy4rZ7cQ4k6n0c1oYQm1gk8yJp9lB2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4"
	mysqlHash  = "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"
)

// sampleAccount builds a live-looking home, dump directory and bundle.
func sampleAccount(t *testing.T) (*Bundle, string, string) {
	t.Helper()
	cert, key := testCert(t, "example.com", "www.example.com")
	home, dumps := t.TempDir(), t.TempDir()
	writeTree(t, home, map[string]string{
		"public_html/index.php":                      "<?php echo 'main';",
		"public_html/wp-config.php":                  "<?php define('DB_NAME','alice_wp');",
		"shop/index.html":                            "shop",
		"public_html/blog/index.html":                "blog",
		"mail/example.com/info/cur/" + mdName:        "Subject: hi\n\nhello",
		"mail/example.com/info/.Sent/cur/2" + mdName: "Subject: sent\n\nx",
		"notes/todo.txt":                             "remember",
		".coco-quarantine/1-abc.q":                   "quarantined",
	})
	if runtime.GOOS != "windows" {
		if err := os.Symlink("index.php", filepath.Join(home, "public_html", "home.php")); err != nil {
			t.Fatal(err)
		}
	}
	writeTree(t, dumps, map[string]string{"mysql/alice_wp.sql": "CREATE TABLE t (id int);\nINSERT INTO t VALUES (1);\n"})
	b := &Bundle{
		FormatVersion: FormatVersion, SourceProduct: string(ProductNative),
		Account: "alice", Owner: "seller", Plan: "starter", PrimaryDomain: "example.com",
		PasswordHash: sha512Hash, Shell: "jailed", ContactEmail: "alice@example.org", QuotaMiB: 2048, PHPVersion: "8.3",
		Domains: []Domain{
			{Name: "example.com", Kind: KindMain, DocrootRel: "public_html", PHPVersion: "8.3"},
			{Name: "shop.example.net", Kind: KindAddon, DocrootRel: "shop", PHPVersion: "8.2"},
			{Name: "blog.example.com", Kind: KindSubdomain, DocrootRel: "public_html/blog", PHPVersion: "8.3"},
			{Name: "example.org", Kind: KindAlias, DocrootRel: "public_html"},
		},
		Mailboxes:  []Mailbox{{Address: "info@example.com", PasswordHash: sha512Hash, QuotaMiB: 500}},
		Forwarders: []Forwarder{{Source: "sales@example.com", Destinations: []string{"info@example.com"}}, {Source: "@example.com", Destinations: []string{"info@example.com"}}},
		Databases:  []Database{{Engine: "mysql", Name: "alice_wp", Users: []DBUser{{Name: "alice_wpu", Host: "localhost", PasswordHash: mysqlHash}}, Dump: "mysql/alice_wp.sql"}},
		DNSZones:   []DNSZone{{Domain: "example.com", Zone: "$TTL 3600\n@ IN A 192.0.2.10\nwww IN CNAME example.com.\n"}},
		TLS:        []TLSCert{{Domain: "example.com", CertPEM: cert, KeyPEM: key}},
		Cron:       []string{"*/15 * * * * /usr/bin/php8.3 /home/alice/public_html/cron.php"},
		FTP:        []FTPAccount{{Login: "deploy", PasswordHash: sha512Hash, DirRel: "public_html"}},
		SSHKeys:    []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample deploy@laptop"},
		Settings: Settings{Apps: []App{
			{Name: "site", Kind: "laravel", Root: "apps/site", Domain: "example.com", Path: "/", Env: map[string]string{}, Enabled: true,
				Workers: []AppWorker{{Name: "queue", Run: []string{"queue:work"}, Processes: 2}}, PHP: "8.3", Scheduler: true},
			{Name: "api", Kind: "rust", Root: "apps/api", Startup: "shop-api", Domain: "shop.example.net", Path: "/api", Env: map[string]string{"API_KEY": "k-123"}, Listen: "socket"},
		},
			Sites: []Site{{Domain: "example.com",
				Options: &SiteOptions{Www: "bare", Rewrite: "auto", IndexFiles: []string{"index.php"}, MaxUploadMiB: 256, MaxSeconds: 60, Compress: true, PHP: map[string]string{"memory_limit": "256M"}},
				Protection: &SiteProtection{ProtectedDirs: []ProtectedDir{{Path: "/admin", Realm: "Staff", Users: []DirUser{{Name: "eve", PasswordHash: "$6$eve$hash"}}}},
					Hotlink: &Hotlink{Extensions: []string{"jpg"}, AllowedSites: []string{}, AllowDirect: true}, DenyIPs: []string{"192.0.2.0/24"}, ErrorPages: []ErrorPage{{Code: 404, Path: "/404.html"}}}},
				{Domain: "shop.example.net", RedirectStatus: 302}},
			MailFilters:  []MailboxFilters{{Email: "info@example.com", Filters: agentclient.MailFilters{Rules: []agentclient.FilterRule{}, Autoreply: &agentclient.Autoreply{Enabled: true, Subject: "Away", Message: "Back soon", Days: 1}}}},
			GitRepos:     []GitRepo{{ID: "a1b2c3d4e5f6", Path: "repos/site", URL: "https://git.example.org/site.git", Branch: "main", Target: "public_html", AutoDeploy: true, App: "site", HookHash: strings.Repeat("ab", 32)}},
			WebDisks:     []WebDisk{{Name: "laptop", Folder: "public_html", ReadOnly: true, Digest: strings.Repeat("0f", 32)}, {Name: "phone", Digest: strings.Repeat("1e", 32)}},
			FileSettings: json.RawMessage(`{"show_hidden":true,"sort":"size","skip_in_search":["vendor"]}`),
		},
	}
	return b, home, dumps
}

func write(t *testing.T, p Product, b *Bundle, home, dumps string) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps, Now: time.Unix(1765000000, 0)}); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return buf.Bytes()
}

func names(ds []Domain) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Kind+":"+d.Name)
	}
	sort.Strings(out)
	return out
}

// ---------- round trips ----------

func TestNativeRoundTripKeepsEverything(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	arc := write(t, ProductNative, b, home, dumps)
	res, home2, dumps2 := readInto(t, arc, ProductAuto)
	if res.Product != ProductNative {
		t.Fatalf("detected %s", res.Product)
	}
	got := res.Bundle
	want := *b
	want.SourceProduct, want.CreatedAt = string(ProductNative), got.CreatedAt
	want.Databases = []Database{{Engine: "mysql", Name: "alice_wp", Users: b.Databases[0].Users, Dump: "mysql/alice_wp.sql"}}
	want.Warnings = nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bundle changed:\n got %+v\nwant %+v", got, want)
	}
	src, dst := readTree(t, home), readTree(t, home2)
	delete(src, ".coco-quarantine/1-abc.q")
	if !reflect.DeepEqual(src, dst) {
		t.Fatalf("files differ:\n got %v\nwant %v", dst, src)
	}
	if readTree(t, dumps2)["mysql/alice_wp.sql"] != readTree(t, dumps)["mysql/alice_wp.sql"] {
		t.Fatal("dump differs")
	}
	if runtime.GOOS != "windows" {
		if target, err := os.Readlink(filepath.Join(home2, "public_html", "home.php")); err != nil || target != "index.php" {
			t.Fatalf("symlink not kept: %q %v", target, err)
		}
	}
}

func TestCPanelRoundTripAndRestorePlan(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	arc := write(t, ProductCPanel, b, home, dumps)
	res, home2, dumps2 := readInto(t, arc, ProductAuto)
	if res.Product != ProductCPanel {
		t.Fatalf("detected %s", res.Product)
	}
	g := res.Bundle
	if g.Account != "alice" || g.Owner != "seller" || g.PrimaryDomain != "example.com" || g.PasswordHash != sha512Hash || g.Shell != "jailed" || g.QuotaMiB != 2048 {
		t.Fatalf("account fields: %+v", g)
	}
	if !reflect.DeepEqual(names(g.Domains), names(b.Domains)) {
		t.Fatalf("domains: %v", names(g.Domains))
	}
	for _, d := range g.Domains {
		if d.Name == "shop.example.net" && (d.DocrootRel != "shop" || d.PHPVersion != "8.2") {
			t.Fatalf("addon settings lost: %+v", d)
		}
	}
	if !reflect.DeepEqual(g.Mailboxes, b.Mailboxes) || len(g.Forwarders) != 2 || !reflect.DeepEqual(g.Cron, b.Cron) || !reflect.DeepEqual(g.SSHKeys, b.SSHKeys) {
		t.Fatalf("mail, cron or keys: %+v", g)
	}
	if len(g.Databases) != 1 || !reflect.DeepEqual(g.Databases[0].Users, b.Databases[0].Users) || g.Databases[0].Dump == "" {
		t.Fatalf("databases: %+v", g.Databases)
	}
	if len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" || len(g.FTP) != 1 || g.FTP[0].DirRel != "public_html" {
		t.Fatalf("tls or ftp: %+v %+v", g.TLS, g.FTP)
	}
	files := readTree(t, home2)
	if files["public_html/index.php"] != "<?php echo 'main';" || files["mail/example.com/info/.Sent/cur/2"+mdName] == "" || files["notes/todo.txt"] != "remember" {
		t.Fatalf("home files: %v", files)
	}
	if _, ok := files[".coco-quarantine/1-abc.q"]; ok {
		t.Fatal("quarantine must not be backed up")
	}
	if readTree(t, dumps2)["mysql/alice_wp.sql"] == "" {
		t.Fatal("dump missing")
	}

	// The read backup feeds the existing restore planner.
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	r := plan.Report
	if r.Account != "alice" || r.MailboxesPreserved != 1 || r.ForwardersCount != 2 || r.TLSCertsCount != 1 || r.CronJobsCount != 1 || r.SSHKeysCount != 1 || len(r.Databases) != 1 || !r.Databases[0].HashPreserved {
		t.Fatalf("plan report: %+v", r)
	}
	if !r.Settings.AccountHashPreserved || len(r.Domains) != 4 {
		t.Fatalf("plan settings: %+v domains=%v", r.Settings, r.Domains)
	}
	if len(plan.Operations) == 0 {
		t.Fatal("planner produced no operations")
	}
	// Dumps are restored by the restore job, so they must not hold the plan.
	if len(r.Holds) != 0 {
		t.Fatalf("a backup with databases must not be held: %v", r.Holds)
	}
}

func TestDirectAdminRoundTrip(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	arc := write(t, ProductDirectAdmin, b, home, dumps)
	res, home2, _ := readInto(t, arc, ProductAuto)
	if res.Product != ProductDirectAdmin {
		t.Fatalf("detected %s", res.Product)
	}
	g := res.Bundle
	if g.Account != "alice" || g.PasswordHash != sha512Hash || len(g.Mailboxes) != 1 || len(g.Forwarders) != 2 || len(g.TLS) != 1 || len(g.FTP) != 1 {
		t.Fatalf("bundle: %+v", g)
	}
	if !reflect.DeepEqual(names(g.Domains), names(b.Domains)) {
		t.Fatalf("domains: %v", names(g.Domains))
	}
	files := readTree(t, home2)
	// Document roots move to DirectAdmin's layout; everything else comes back from home.tar.gz.
	for p, want := range map[string]string{
		"domains/example.com/public_html/index.php":       "<?php echo 'main';",
		"domains/example.com/public_html/blog/index.html": "blog",
		"domains/shop.example.net/public_html/index.html": "shop",
		"mail/example.com/info/cur/" + mdName:             "Subject: hi\n\nhello",
		"notes/todo.txt":                                  "remember",
	} {
		if files[p] != want {
			t.Fatalf("%s = %q (files %v)", p, files[p], files)
		}
	}
	if len(g.Databases) != 1 || len(g.Databases[0].Users) != 1 || g.Databases[0].Users[0].PasswordHash != mysqlHash || g.Databases[0].Dump == "" {
		t.Fatalf("databases: %+v", g.Databases)
	}
}

func TestConvertBetweenPanels(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	da := write(t, ProductDirectAdmin, b, home, dumps)
	r1, h1, d1 := readInto(t, da, ProductAuto)
	cp := write(t, ProductCPanel, &r1.Bundle, h1, d1)
	r2, h2, d2 := readInto(t, cp, ProductAuto)
	nat := write(t, ProductNative, &r2.Bundle, h2, d2)
	r3, h3, _ := readInto(t, nat, ProductAuto)
	if r3.Bundle.Account != "alice" || len(r3.Bundle.Mailboxes) != 1 || len(r3.Bundle.Databases) != 1 || len(r3.Bundle.Domains) != 4 {
		t.Fatalf("lost data across conversions: %+v", r3.Bundle)
	}
	if readTree(t, h3)["domains/example.com/public_html/index.php"] != "<?php echo 'main';" {
		t.Fatal("files lost across conversions")
	}
}

// A restored file takes the old one's place. Writing into it would also change
// its other name, and fail when the file is a program that runs.
func TestRestoredFilesReplaceOldOnes(t *testing.T) {
	home := t.TempDir()
	writeTree(t, home, map[string]string{"bin/app": "older and longer", "bin/app-1": ""})
	if err := os.Remove(filepath.Join(home, "bin", "app-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(home, "bin", "app"), filepath.Join(home, "bin", "app-1")); err != nil {
		t.Skip("no hard links here:", err)
	}
	restore := func(body string) {
		t.Helper()
		sink, err := NewSink(home, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer sink.Close()
		arc := mkTar(t, file("eve/account.json", `{"format_version":1,"account":"eve","primary_domain":"example.com","domains":[{"name":"example.com","kind":"main"}]}`),
			ent{name: "eve/home/bin/app", body: body, typ: tar.TypeReg, mode: 0o755})
		if _, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink}); err != nil {
			t.Fatal(err)
		}
	}
	restore("new")
	if got := readTree(t, home); got["bin/app"] != "new" || got["bin/app-1"] != "older and longer" {
		t.Fatalf("files: %v", got)
	}
	if runtime.GOOS != "linux" {
		return
	}
	program, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Skip(err)
	}
	restore(string(program))
	run := exec.Command(filepath.Join(home, "bin", "app"), "30")
	if err := run.Start(); err != nil {
		t.Skip("programs do not start in this folder:", err)
	}
	defer func() { _ = run.Process.Kill(); _ = run.Wait() }()
	restore("while it runs")
	if got := readTree(t, home)["bin/app"]; got != "while it runs" {
		t.Fatalf("a running program: %q", got)
	}
}

// Only CocoPanel's own format keeps apps; the others say what they leave out.
func TestAppsInEveryFormat(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	res, _, _ := readInto(t, write(t, ProductNative, b, home, dumps), ProductAuto)
	in := PlannerInputs(res)
	if len(in.Apps) != 2 || in.Apps[1].Name != "api" || in.Apps[1].Root != "apps/api" || in.Apps[1].Enabled {
		t.Fatalf("for the report: %+v", in.Apps)
	}
	if len(in.Sites) != 2 || in.Sites[0] != "example.com" || len(in.MailFilters) != 1 || len(in.GitRepos) != 1 || in.GitRepos[0] != "repos/site" {
		t.Fatalf("for the report: %+v %+v %+v", in.Sites, in.MailFilters, in.GitRepos)
	}
	if all, _ := json.Marshal(in); strings.Contains(string(all), "k-123") || strings.Contains(string(all), "$6$eve") {
		t.Fatal("an app's variables or a folder's password in the planner's inputs")
	}
	for _, p := range []Product{ProductCPanel, ProductDirectAdmin} {
		var buf bytes.Buffer
		stats, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(stats.Warnings, func(w string) bool {
			return strings.Contains(w, "no place for apps") && strings.HasSuffix(w, ": site, api")
		}) {
			t.Fatalf("%s: %v", p, stats.Warnings)
		}
		if said := strings.Join(stats.Warnings, "\n"); !strings.Contains(said, "folder passwords of sites: set these up again after a restore: example.com, shop.example.net") ||
			!strings.Contains(said, "autoreplies of mailboxes: set these up again after a restore: info@example.com") || !strings.Contains(said, "Git deployment: set these up again after a restore: repos/site") ||
			!strings.Contains(said, "Web Disk logins: set these up again after a restore: laptop, phone") || !strings.Contains(said, "no place for the file manager's preferences") {
			t.Fatalf("%s: %s", p, said)
		}
	}
	if got := res.Bundle.Settings; !reflect.DeepEqual(got.WebDisks, b.WebDisks) || string(got.FileSettings) != string(b.FileSettings) {
		t.Fatalf("Web Disk logins and file manager preferences: %+v %s", got.WebDisks, got.FileSettings)
	}
	// One entry that is no app does not stand in the way of the others.
	b.Apps = append(b.Apps, App{Name: "../x"}, App{Name: "api", Kind: "node"})
	b.Sites = append(b.Sites, Site{Domain: "example.com"}, Site{Domain: "no domain"})
	b.GitRepos = append(b.GitRepos, GitRepo{Path: "../etc"})
	b.WebDisks = append(b.WebDisks, WebDisk{Name: "tablet", Digest: "short"}, WebDisk{Name: "nas", Folder: "../etc", Digest: strings.Repeat("2d", 32)},
		WebDisk{Name: "phone", Digest: strings.Repeat("3c", 32)})
	for i := 0; i < MaxApps; i++ {
		b.Apps = append(b.Apps, App{Name: fmt.Sprintf("more-%d", i)})
	}
	res, _, _ = readInto(t, write(t, ProductNative, b, home, dumps), ProductAuto)
	if got := res.Bundle.Apps; len(got) != MaxApps || got[1].Kind != "rust" || got[2].Name != "more-0" || len(res.Bundle.Warnings) != 10 || len(res.Bundle.Sites) != 2 || len(res.Bundle.GitRepos) != 1 || len(res.Bundle.WebDisks) != 2 {
		t.Fatalf("%d apps, warnings %v", len(got), res.Bundle.Warnings)
	}
	// Preferences that are not an object are left out.
	for raw, warned := range map[string]bool{`"broken"`: true, `[1]`: true, `null`: false} {
		b := &Bundle{Settings: Settings{FileSettings: json.RawMessage(raw)}}
		b.cleanSettings()
		if b.FileSettings != nil || (len(b.Warnings) == 1) != warned {
			t.Fatalf("%s: %s %v", raw, b.FileSettings, b.Warnings)
		}
	}
}

// Files of a container's users stay theirs, in CocoPanel's format only.
func TestContainerUsersKeepTheirFiles(t *testing.T) {
	for _, c := range [][4]uint32{{0, 0, 0, 0}, {33, 33, 33, 33}, {999, 0, 999, 0}, {0, 65534, 0, 0}, {33, 65534, 33, 0}, {1 << 20, 5, 0, 5}} {
		if uid, gid := containerIDs(c[0], c[1]); uint32(uid) != c[2] || uint32(gid) != c[3] {
			t.Fatalf("%v is %d:%d", c, uid, gid)
		}
	}
	src := t.TempDir()
	writeTree(t, src, map[string]string{"apps/blog/compose.yaml": "x", "apps/blog/www/index.php": "x", "apps/blog/db/ibdata1": "x"})
	owners := map[string][2]int{"www": {33, 33}, "index.php": {33, 33}, "db": {999, 999}, "ibdata1": {70000, 1}}
	b := &Bundle{Account: "alice", PrimaryDomain: "alice.example", Domains: []Domain{{Name: "alice.example", Kind: KindMain}}}
	pack := func(prod Product) []byte {
		var buf bytes.Buffer
		opt := WriteOptions{Product: prod, Bundle: b, HomeDir: src, owner: func(fi fs.FileInfo) (int, int) {
			who := owners[fi.Name()]
			return who[0], who[1]
		}}
		if _, err := Write(&buf, opt); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	for _, c := range []struct {
		name, want string
		arc        []byte
	}{
		// No ID that a container cannot have.
		{"CocoPanel", "apps/blog/db=999:999 apps/blog/www/index.php=33:33 apps/blog/www=33:33", pack(ProductNative)},
		{"cPanel, written here", "", pack(ProductCPanel)},
		// mkTar gives its files to user 1001, as their server had them.
		{"cPanel", "", gz(t, mkTar(t, dir("cpmove-bob/"), file("cpmove-bob/version", "pkgacct version: 10\narchive version: 4\n"),
			file("cpmove-bob/cp/bob", "DNS=example.com\n"), file("cpmove-bob/homedir/public_html/index.php", "x")))},
	} {
		sink, err := NewSink(t.TempDir(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		given := []string{}
		sink.chown = func(_ *os.Root, rel string, uid, gid int) error {
			given = append(given, fmt.Sprintf("%s=%d:%d", rel, uid, gid))
			return nil
		}
		res, err := Read(bytes.NewReader(c.arc), ReadOptions{Sink: sink})
		sink.Close()
		if err != nil || res.Files == 0 {
			t.Fatalf("%s: %v", c.name, err)
		}
		slices.Sort(given)
		if got := strings.Join(given, " "); got != c.want {
			t.Fatalf("%s: owners %q, want %q", c.name, got, c.want)
		}
	}
}

// A native backup's PostgreSQL database is planned like a MySQL one: it is
// created with its user's SCRAM-SHA-256 hash, and its dump is handed on.
func TestNativePostgresReachesThePlanner(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	scram := "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$" + strings.Repeat("A", 43) + "=:" + strings.Repeat("B", 43) + "="
	b.Databases = append(b.Databases, Database{Engine: "postgresql", Name: "alice_pg", Users: []DBUser{{Name: "alice_pgu", Host: "localhost", PasswordHash: scram}}, Dump: "postgresql/alice_pg.sql"})
	writeTree(t, dumps, map[string]string{"postgresql/alice_pg.sql": "CREATE TABLE p (id int);\n"})
	res, _, dumps2 := readInto(t, write(t, ProductNative, b, home, dumps), ProductAuto)
	if readTree(t, dumps2)["postgresql/alice_pg.sql"] != "CREATE TABLE p (id int);\n" {
		t.Fatalf("dumps: %v", readTree(t, dumps2))
	}
	in := PlannerInputs(res)
	if in.Files["pgsql_grants.txt"] != "alice_pg|alice_pgu|"+scram+"\n" || in.Files["pgsql_databases.txt"] != "alice_pg\n" || strings.Contains(in.Files["mysql_grants.txt"], "alice_pg") {
		t.Fatalf("planner files: %q %q", in.Files["pgsql_grants.txt"], in.Files["pgsql_databases.txt"])
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: in, RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil || !plan.Report.ReadyToExecute {
		t.Fatalf("plan: %v %q", err, plan.Report.Holds)
	}
	engines := map[string]string{}
	for _, op := range plan.Operations {
		var r agentclient.ProvisionDatabaseRequest
		if err := json.Unmarshal(op, &r); err != nil {
			t.Fatal(err)
		}
		if r.Action == "provision-database" {
			engines[r.DbName] = r.Engine + " " + r.DbUser + " " + r.Host + " " + r.PasswordHash
		}
	}
	if engines["alice_pg"] != "postgresql alice_pgu localhost "+scram || engines["alice_wp"] != "mariadb alice_wpu localhost "+mysqlHash {
		t.Fatalf("provisioned: %q", engines)
	}
}

func TestNativeLayoutIsOnePlainFolder(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	arc := write(t, ProductNative, b, home, dumps)
	plain, done, err := decompress(bytes.NewReader(arc))
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	tr := tar.NewReader(plain)
	var members []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		members = append(members, h.Name)
	}
	if len(members) < 3 || members[0] != "alice/" || members[1] != "alice/account.json" || members[2] != "alice/README.txt" {
		t.Fatalf("archive must start with the account folder, account.json and README.txt: %v", members[:3])
	}
	want := []string{
		"alice/home/public_html/index.php", "alice/home/notes/todo.txt",
		"alice/home/mail/example.com/info/cur/" + mdName, "alice/databases/alice_wp.sql",
		"alice/dns/example.com.zone", "alice/ssl/example.com.crt", "alice/ssl/example.com.key", "alice/cron.txt",
	}
	have := map[string]bool{}
	for _, m := range members {
		have[m] = true
		if !strings.HasPrefix(m, "alice/") {
			t.Fatalf("member outside the account folder: %s", m)
		}
		if strings.HasPrefix(m, "alice/mail/") || strings.HasPrefix(m, "alice/files/") || strings.Contains(m, ".coco-quarantine") {
			t.Fatalf("home/ mirrors /home/alice (mail included), quarantine is left out: %s", m)
		}
	}
	for _, w := range want {
		if !have[w] {
			t.Fatalf("missing %s in %v", w, members)
		}
	}
}

// Nightly off-server backups stream a plain tar into restic, which
// deduplicates it against the night before. That only works if unchanged
// files and folders produce the same bytes each time.
func TestPlainTarIsStableBetweenBackups(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	pack := func(now time.Time) []byte {
		var buf bytes.Buffer
		if _, err := Write(&buf, WriteOptions{Product: ProductNative, Bundle: b, HomeDir: home, DumpDir: dumps, Now: now, Uncompressed: true}); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	first, second := pack(time.Unix(1765000000, 0)), pack(time.Unix(1765086400, 0))
	if bytes.HasPrefix(first, magicZstd) || bytes.HasPrefix(first, magicGzip) {
		t.Fatal("expected a plain tar")
	}
	// Everything from the first home entry on is identical: only the
	// account.json and README.txt dates change.
	start := func(arc []byte) int {
		i := bytes.Index(arc, []byte("alice/home/"))
		if i < 0 {
			t.Fatal("no home in the backup")
		}
		return i
	}
	if !bytes.Equal(first[start(first):], second[start(second):]) {
		t.Fatal("unchanged files and folders must produce the same bytes")
	}
	// And the plain tar restores like the compressed one.
	res, _, _ := readInto(t, second, ProductNative)
	if res.Bundle.Account != "alice" || res.Files == 0 {
		t.Fatalf("plain tar did not read back: %+v", res)
	}
}

// ---------- real-layout readers ----------

func TestRealCPanelLayout(t *testing.T) {
	cert, key := testCert(t, "example.com")
	homedirTar := mkTar(t, file("public_html/index.php", "x"), file("etc/example.com/shadow", "info:"+sha512Hash+":19000::::::\n"),
		file("etc/example.com/quota", "info:104857600\n"), file("mail/example.com/info/cur/1"+mdName, "m"))
	arc := gz(t, mkTar(t,
		dir("cpmove-bob/"),
		file("cpmove-bob/version", "pkgacct version: 10\narchive version: 4\n"),
		file("cpmove-bob/cp/bob", "DNS=example.com\nOWNER=root\nPLAN=gold\nCONTACTEMAIL=bob@example.org\n"),
		file("cpmove-bob/shadow", sha512Hash+"\n"),
		file("cpmove-bob/shell", "/usr/local/cpanel/bin/noshell\n"),
		file("cpmove-bob/userdata/main", "---\naddon_domains:\n  addon.net: addon.example.com\nmain_domain: example.com\nparked_domains:\n  - parked.org\nsub_domains:\n  - addon.example.com\n  - dev.example.com\n"),
		file("cpmove-bob/userdata/example.com", "---\ndocumentroot: /home/bob/public_html\nphpversion: ea-php81\n"),
		file("cpmove-bob/userdata/addon.example.com", "---\ndocumentroot: /home/bob/addon.net\nphpversion: ea-php74\n"),
		file("cpmove-bob/userdata/dev.example.com", "---\ndocumentroot: /home/bob/public_html/dev\n"),
		file("cpmove-bob/va/example.com", "sales@example.com: info@example.com\n*: :fail: No Such User Here\nbounce@example.com: |/usr/local/bin/script\n"),
		file("cpmove-bob/mysql/bob_wp.create", "CREATE DATABASE `bob_wp`;\n"),
		file("cpmove-bob/mysql/bob_wp.sql", "-- dump\n"),
		file("cpmove-bob/mysql.sql", "GRANT USAGE ON *.* TO 'bob_u'@'localhost' IDENTIFIED BY PASSWORD '"+mysqlHash+"';\nGRANT ALL PRIVILEGES ON `bob\\_wp`.* TO 'bob_u'@'localhost';\nCREATE USER 'bob_m8'@'localhost' IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$abc';\nGRANT SELECT ON `bob\\_wp`.* TO 'bob_m8'@'localhost';\n"),
		file("cpmove-bob/sslkeys/example_com_a1b2c.key", key),
		file("cpmove-bob/sslcerts/example_com_a1b2c_d3e4_1800000000_abc.crt", cert),
		file("cpmove-bob/cron/bob", "MAILTO=\"\"\n0 3 * * * /usr/local/bin/php /home/bob/cron.php\n"),
		file("cpmove-bob/proftpdpasswd", "bob:"+sha512Hash+":1001:1001::/home/bob:/bin/ftpsh\nftp1@example.com:"+sha512Hash+":1001:1001:bob:/home/bob/public_html/uploads:/bin/ftpsh\nbob_logs:x:1:1::/usr/local/apache/domlogs/bob:/bin/ftpsh\n"),
		file("cpmove-bob/homedir.tar", string(homedirTar)),
		file("cpmove-bob/logs/example.com-ssl_log", "ignored"),
	))
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if g.Account != "bob" || g.Plan != "gold" || g.Shell != "none" || g.PHPVersion != "8.1" {
		t.Fatalf("account: %+v", g)
	}
	want := []string{"addon:addon.net", "alias:parked.org", "main:example.com", "subdomain:dev.example.com"}
	if !reflect.DeepEqual(names(g.Domains), want) {
		t.Fatalf("domains %v", names(g.Domains))
	}
	for _, d := range g.Domains {
		if d.Name == "addon.net" && (d.DocrootRel != "addon.net" || d.PHPVersion != "7.4") {
			t.Fatalf("addon docroot or PHP from its backing subdomain: %+v", d)
		}
	}
	if len(g.Mailboxes) != 1 || g.Mailboxes[0].QuotaMiB != 100 {
		t.Fatalf("mailboxes from homedir.tar: %+v", g.Mailboxes)
	}
	if len(g.Forwarders) != 1 || len(g.Warnings) < 2 {
		t.Fatalf("forwarders %+v warnings %v", g.Forwarders, g.Warnings)
	}
	if len(g.Databases) != 1 || len(g.Databases[0].Users) != 2 || g.Databases[0].Dump != "mysql/bob_wp.sql" {
		t.Fatalf("databases (escaped name, two users): %+v", g.Databases)
	}
	if len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" {
		t.Fatalf("certificate matched by key and name: %+v", g.TLS)
	}
	if len(g.Cron) != 1 || len(g.FTP) != 1 || g.FTP[0].DirRel != "public_html/uploads" {
		t.Fatalf("cron %v ftp %+v", g.Cron, g.FTP)
	}
	if readTree(t, home)["public_html/index.php"] != "x" || readTree(t, dumps)["mysql/bob_wp.sql"] != "-- dump\n" {
		t.Fatal("data not extracted from homedir.tar")
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res)}, 40000, 100000, time.Now())
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	// The plan keeps each domain's folder and PHP version, the addon's too.
	planned := map[string]string{}
	for _, d := range plan.Report.Domains {
		planned[d.Domain] = d.DocrootRel + " " + d.PhpVersion
	}
	wantPlanned := map[string]string{"example.com": "public_html 8.1", "addon.net": "addon.net 7.4", "dev.example.com": "public_html/dev 8.1", "parked.org": "public_html 8.1"}
	if !reflect.DeepEqual(planned, wantPlanned) {
		t.Fatalf("planned domains %v, want %v", planned, wantPlanned)
	}
}

func TestHestiaLayout(t *testing.T) {
	web := zst(t, mkTar(t, dir("./public_html/"), file("./public_html/index.php", "hestia site"), file("./private/secret.txt", "s")))
	mail := zst(t, mkTar(t, file("info/cur/1"+mdName, "hestia mail"), file("info/.Sent/cur/2"+mdName, "sent")))
	sql := zst(t, []byte("CREATE TABLE h (x int);\n"))
	arc := mkTar(t,
		file("pam/passwd", "carol:x:1003:1003::/home/carol:/bin/bash\n"),
		file("pam/shadow", "carol:"+sha512Hash+":19000:0:99999:7:::\n"),
		file("hestia/user.conf", "PACKAGE='default' CONTACT='carol@example.org' SHELL='nologin' SUSPENDED='no'\n"),
		file("web/example.com/hestia/web.conf", "DOMAIN='example.com' IP='192.0.2.5' ALIAS='www.example.com,shop.example.com' BACKEND='PHP-8_2' SSL_FORCE='yes' FTP_USER='carol_up' FTP_MD5='"+sha512Hash+"' FTP_PATH='/uploads' TIME='09:00:00' DATE='2023-05-01'\n"),
		file("web/example.com/domain_data.tar.zst", string(web)),
		// Added later, so not the main domain, and served from a folder
		// of example.com's site.
		file("web/aaa.example.net/hestia/web.conf", "DOMAIN='aaa.example.net' CUSTOM_DOCROOT='/home/carol/web/example.com/public_html/aaa/' BACKEND='PHP-8_2' TIME='10:00:00' DATE='2024-01-01'\n"),
		// Hestia keeps a copy unless FWD_ONLY is yes; an account that only
		// forwards and has no password is a forwarder.
		file("mail/example.com/hestia/example.com.conf", "ACCOUNT='info' ALIAS='sales,bad alias' FWD='boss@example.org' FWD_ONLY='' MD5='{SHA512-CRYPT}"+sha512Hash+"' QUOTA='1024'\n"+
			"ACCOUNT='fw' ALIAS='' FWD='x@example.org' FWD_ONLY='yes' MD5='' QUOTA='unlimited'\n"),
		file("mail/example.com/hestia/mail.conf", "DOMAIN='example.com' CATCHALL='info@example.com'\n"),
		file("mail/example.com/accounts.tar.zst", string(mail)),
		file("dns/example.com/hestia/example.com.conf", "ID='1' RECORD='@' TYPE='A' PRIORITY='' VALUE='192.0.2.5' SUSPENDED='no' TTL='3600'\nID='2' RECORD='@' TYPE='MX' PRIORITY='10' VALUE='mail.example.com.' SUSPENDED='no'\nID='3' RECORD='@' TYPE='TXT' VALUE='v=spf1 a mx -all' SUSPENDED='no'\n"),
		file("db/carol_wp/hestia/db.conf", "DB='carol_wp' DBUSER='carol_wp' MD5='"+mysqlHash+"' HOST='localhost' TYPE='mysql'\n"),
		file("db/carol_wp/carol_wp.mysql.sql.zst", string(sql)),
		file("cron/cron.conf", "JOB='1' MIN='*/5' HOUR='*' DAY='*' MONTH='*' WDAY='*' CMD='/usr/bin/php /home/carol/web/example.com/public_html/cron.php' SUSPENDED='no'\n"),
	)
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if res.Product != ProductHestia || g.Account != "carol" || g.PrimaryDomain != "example.com" || g.PHPVersion != "8.2" || g.PasswordHash != sha512Hash {
		t.Fatalf("account: %+v", g)
	}
	if !reflect.DeepEqual(names(g.Domains), []string{"addon:aaa.example.net", "alias:shop.example.com", "main:example.com"}) || g.Domains[0].DocrootRel != "web/example.com/public_html" {
		t.Fatalf("domains %+v", g.Domains)
	}
	for _, d := range g.Domains {
		if d.Name == "aaa.example.net" && d.DocrootRel != "web/example.com/public_html/aaa" {
			t.Fatalf("custom document root: %+v", d)
		}
	}
	if len(g.Mailboxes) != 1 || g.Mailboxes[0].Address != "info@example.com" || g.Mailboxes[0].PasswordHash != sha512Hash || g.Mailboxes[0].QuotaMiB != 1024 {
		t.Fatalf("mailboxes: %+v", g.Mailboxes)
	}
	fwd := map[string]string{}
	for _, f := range g.Forwarders {
		fwd[f.Source] = strings.Join(f.Destinations, ",")
	}
	wantFwd := map[string]string{
		"info@example.com": "info@example.com,boss@example.org", "fw@example.com": "x@example.org",
		"sales@example.com": "info@example.com", "@example.com": "info@example.com",
	}
	if !reflect.DeepEqual(fwd, wantFwd) || !strings.Contains(strings.Join(g.Warnings, " "), `"bad alias"`) {
		t.Fatalf("forwarders %v, warnings %q", fwd, g.Warnings)
	}
	if len(g.FTP) != 1 || g.FTP[0].DirRel != "web/example.com/uploads" {
		t.Fatalf("FTP_PATH is below web/<domain>: %+v", g.FTP)
	}
	if len(g.DNSZones) != 1 || !strings.Contains(g.DNSZones[0].Zone, "@\t\tIN\tMX\t10 mail.example.com.") || !strings.Contains(g.DNSZones[0].Zone, `"v=spf1 a mx -all"`) {
		t.Fatalf("zone: %q", g.DNSZones)
	}
	if len(g.Databases) != 1 || g.Databases[0].Dump != "mysql/carol_wp.sql" || len(g.Cron) != 1 {
		t.Fatalf("db/cron: %+v %v", g.Databases, g.Cron)
	}
	files := readTree(t, home)
	if files["web/example.com/public_html/index.php"] != "hestia site" || files["mail/example.com/info/.Sent/cur/2"+mdName] != "sent" {
		t.Fatalf("files: %v", files)
	}
	if readTree(t, dumps)["mysql/carol_wp.sql"] != "CREATE TABLE h (x int);\n" {
		t.Fatal("zstd dump not decompressed")
	}
	if _, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res)}, 40000, 100000, time.Now()); err != nil {
		t.Fatalf("planner: %v", err)
	}
}

func TestCyberPanelLayout(t *testing.T) {
	meta := `<?xml version="1.0"?><metaFile><VERSION>2.3</VERSION><masterDomain>example.com</masterDomain>
<phpSelection>PHP 8.1</phpSelection><externalApp>examp1234</externalApp>
<ChildDomains><domain><domain>blog.example.com</domain><phpSelection>PHP 7.4</phpSelection><path>/home/example.com/public_html/blog</path></domain></ChildDomains>
<Databases><database><dbName>examp_wp</dbName><dbUser>examp_u</dbUser><password>` + mysqlHash + `</password></database></Databases>
<dnsrecords><dnsrecord><type>A</type><name>example.com</name><content>192.0.2.9</content><priority>0</priority></dnsrecord>
<dnsrecord><type>A</type><name>other.org</name><content>192.0.2.1</content></dnsrecord></dnsrecords>
<emails><emailAccount><email>info@example.com</email><password>{CRYPT}` + sha512Hash + `</password></emailAccount></emails></metaFile>`
	// Before 2.3, meta.xml has no BackupWholeDir and public_html/ is the main
	// site. vmail/ is /home/vmail/<domain>/ in every release.
	arc := gz(t, mkTar(t,
		file("backup-example.com-12.01.2026/meta.xml", meta),
		file("backup-example.com-12.01.2026/public_html/index.php", "cyber"),
		file("backup-example.com-12.01.2026/vmail/info/Maildir/cur/1"+mdName, "cyber mail"),
		file("backup-example.com-12.01.2026/examp_wp.sql", "-- cyber dump\n"),
		file("backup-example.com-12.01.2026/shop.example.com-docroot/index.html", "child"),
	))
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if res.Product != ProductCyberPanel || g.Account != "examp1234" || g.PHPVersion != "8.1" {
		t.Fatalf("account: %+v", g)
	}
	if len(g.Domains) != 2 || g.Domains[1].DocrootRel != "public_html/blog" || g.Domains[1].PHPVersion != "7.4" {
		t.Fatalf("domains: %+v", g.Domains)
	}
	if len(g.Mailboxes) != 1 || g.Mailboxes[0].PasswordHash != sha512Hash || len(g.DNSZones) != 1 || strings.Contains(g.DNSZones[0].Zone, "other.org") {
		t.Fatalf("mail/dns: %+v %+v", g.Mailboxes, g.DNSZones)
	}
	want := map[string]string{"public_html/index.php": "cyber", "mail/example.com/info/cur/1" + mdName: "cyber mail"}
	if got := readTree(t, home); !reflect.DeepEqual(got, want) || readTree(t, dumps)["mysql/examp_wp.sql"] == "" {
		t.Fatalf("cyberpanel data not placed: %v", got)
	}
	if !slices.ContainsFunc(g.Warnings, func(w string) bool { return strings.Contains(w, "shop.example.com-docroot") }) {
		t.Fatalf("an older child folder must be named: %q", g.Warnings)
	}
}

// From 2.3 on, public_html/ is the whole home, /home/<domain>/, and the
// restore may unpack into an account that is in use: only what the backup
// brings is moved, wherever meta.xml is in the archive.
func TestCyberPanelWholeHome(t *testing.T) {
	meta := `<?xml version="1.0"?><metaFile><VERSION>2.4</VERSION><BUILD>4</BUILD><BackupWholeDir>1</BackupWholeDir>
<masterDomain>example.com</masterDomain><phpSelection>PHP 8.2</phpSelection><externalApp>examp1234</externalApp>
<ChildDomains><domain><domain>shop.example.net</domain><phpSelection>PHP 8.2</phpSelection><path>/home/example.com/shop</path></domain></ChildDomains>
<emails><emailAccount><email>info@example.com</email><password>{CRYPT}` + sha512Hash + `</password></emailAccount></emails></metaFile>`
	arc := gz(t, mkTar(t,
		dir("./"),
		dir("./public_html/"),
		file("./public_html/public_html/index.php", "new main"),
		file("./public_html/public_html/uploads", "a file where the home has a folder"),
		file("./public_html/shop/index.html", "shop"),
		file("./public_html/.bashrc", "# cyber"),
		file("./public_html/"+cyberHomeStaging+"/x", "odd"),
		file("./vmail/info/Maildir/cur/1"+mdName, "cyber mail"),
		file("./vmail/info/Maildir/.Sent/cur/2"+mdName, "sent"),
		file("./vmail/info/Maildir/dovecot.index.cache", "cache"),
		file("./vmail/info/.dovecot.lda-dupes", "dupes"),
		file("./vmail/info/.dovecot.sieve", "keep;"),
		file("./vmail/info/sieve/filter.sieve", "keep;"),
		file("./vhost.conf", "server {}"),
		file("./meta.xml", meta),
	))

	home, dumps := t.TempDir(), t.TempDir()
	writeTree(t, home, map[string]string{
		"public_html/index.php":           "old main",
		"public_html/old.php":             "stays",
		"public_html/uploads/photo.jpg":   "stays",
		"notes/keep.txt":                  "stays",
		"mail/example.com/info/cur/old":   "old mail",
		cyberHomeStaging + "/stale.txt":   "from a restore that stopped",
		cyberMailStaging + "/info/cur/st": "from a restore that stopped",
	})
	sink, err := NewSink(home, dumps)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink})
	sink.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.Product != ProductCyberPanel || res.Bundle.Domains[1].DocrootRel != "shop" {
		t.Fatalf("%s %+v", res.Product, res.Bundle.Domains)
	}
	want := map[string]string{
		"public_html/index.php":                      "new main",
		"public_html/old.php":                        "stays",
		"public_html/uploads/photo.jpg":              "stays",
		"shop/index.html":                            "shop",
		".bashrc":                                    "# cyber",
		"notes/keep.txt":                             "stays",
		"mail/example.com/info/cur/old":              "old mail",
		"mail/example.com/info/cur/1" + mdName:       "cyber mail",
		"mail/example.com/info/.Sent/cur/2" + mdName: "sent",
	}
	if got := readTree(t, home); !reflect.DeepEqual(got, want) {
		t.Fatalf("home:\n got %v\nwant %v", got, want)
	}
	warned := func(part string) bool {
		return slices.ContainsFunc(res.Bundle.Warnings, func(w string) bool { return strings.Contains(w, part) })
	}
	if !warned("1 file(s) of the backup were left out") || !warned(`"vmail/info/sieve"`) || !warned(`"vmail/info/.dovecot.sieve"`) || warned("lda-dupes") {
		t.Fatalf("warnings %q", res.Bundle.Warnings)
	}
	if m := res.Mail; m.Mailboxes != 1 || m.Messages != 2 || m.Folders != 1 || m.CacheDropped != 1 {
		t.Fatalf("mail summary %+v", m)
	}

	// An inspection names the same places, without unpacking.
	res, err = Read(bytes.NewReader(arc), ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"public_html/index.php", "shop/index.html", ".bashrc", "mail/example.com/info/cur/1" + mdName} {
		if !slices.Contains(res.HomePaths, p) {
			t.Fatalf("home paths lack %s: %q", p, res.HomePaths)
		}
	}
	for _, p := range res.HomePaths {
		if strings.Contains(p, cyberHomeStaging) || strings.Contains(p, cyberMailStandIn) {
			t.Fatalf("staging path %s", p)
		}
	}
	if res.Mail.Mailboxes != 1 || res.Mail.Messages != 2 {
		t.Fatalf("mail summary %+v", res.Mail)
	}

	// A read that stops takes its staging folders away and leaves the
	// account's own files alone.
	home = t.TempDir()
	writeTree(t, home, map[string]string{"public_html/index.php": "in use", "mail/example.com/info/cur/old": "old mail"})
	sink, err = NewSink(home, dumps)
	if err != nil {
		t.Fatal(err)
	}
	noMeta := gz(t, mkTar(t, file("./public_html/public_html/index.php", "new"), file("./vmail/info/Maildir/cur/1"+mdName, "x")))
	_, err = Read(bytes.NewReader(noMeta), ReadOptions{Sink: sink})
	sink.Close()
	if err == nil || !strings.Contains(err.Error(), "meta.xml") {
		t.Fatalf("err %v", err)
	}
	if got := readTree(t, home); !reflect.DeepEqual(got, map[string]string{"public_html/index.php": "in use", "mail/example.com/info/cur/old": "old mail"}) {
		t.Fatalf("home after a failed read: %v", got)
	}
	for _, p := range []string{cyberHomeStaging, cyberMailStaging} {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(p))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
}

// ---------- hostile input ----------

func TestHostileArchives(t *testing.T) {
	base := []ent{file("eve/account.json", `{"format_version":1,"account":"eve","primary_domain":"example.com","domains":[{"name":"example.com","kind":"main","docroot_rel":"public_html"}]}`)}
	read := func(entries ...ent) error {
		home, dumps := t.TempDir(), t.TempDir()
		sink, _ := NewSink(home, dumps)
		defer sink.Close()
		_, err := Read(bytes.NewReader(mkTar(t, append(append([]ent(nil), base...), entries...)...)), ReadOptions{Sink: sink, Limits: Limits{MaxEntries: 50, MaxFileBytes: 1 << 10}})
		return err
	}
	for name, e := range map[string]ent{
		"traversal": file("eve/home/../../escape", "x"),
		"absolute":  file("/etc/cron.d/x", "x"),
		"oversize":  file("eve/home/big", strings.Repeat("x", 2<<10)),
		"backslash": file(`home\..\x`, "x"),
	} {
		if err := read(e); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	many := make([]ent, 60)
	for i := range many {
		many[i] = file("eve/home/f"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+".txt", "x")
	}
	if err := read(many...); err == nil {
		t.Fatal("entry limit not enforced")
	}

	// Links leaving the tree, hard links and devices are skipped, not followed.
	home, dumps := t.TempDir(), t.TempDir()
	outside := t.TempDir()
	sink, _ := NewSink(home, dumps)
	arc := mkTar(t, append(base,
		link("eve/home/evil", "../../../etc/passwd"),
		ent{name: "eve/home/hard", typ: tar.TypeLink, link: "eve/home/x"},
		ent{name: "eve/home/dev", typ: tar.TypeChar},
		ent{name: "eve/home/suid", body: "x", typ: tar.TypeReg, mode: 0o4755},
	)...)
	res, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink})
	sink.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped < 3 {
		t.Fatalf("expected skipped links and devices, got %d", res.Skipped)
	}
	if _, err := os.Lstat(filepath.Join(home, "evil")); err == nil {
		t.Fatal("escaping symlink created")
	}
	if fi, err := os.Stat(filepath.Join(home, "suid")); err != nil || (runtime.GOOS != "windows" && fi.Mode()&os.ModeSetuid != 0) {
		t.Fatalf("setuid bit kept: %v", err)
	}

	// A symlink already in the home is replaced, not written through.
	if runtime.GOOS != "windows" {
		home2 := t.TempDir()
		target := filepath.Join(outside, "victim")
		_ = os.WriteFile(target, []byte("safe"), 0o644)
		_ = os.Symlink(target, filepath.Join(home2, "index.php"))
		sink2, _ := NewSink(home2, "")
		_, err := Read(bytes.NewReader(mkTar(t, append(base, file("eve/home/index.php", "new"))...)), ReadOptions{Sink: sink2})
		sink2.Close()
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(target); string(b) != "safe" {
			t.Fatal("restore wrote through a symlink outside the home")
		}
	}

	if _, err := Read(bytes.NewReader([]byte{0xfd, '7', 'z', 'X', 'Z', 0, 1, 2}), ReadOptions{}); err == nil || !strings.Contains(err.Error(), "xz") {
		t.Fatalf("xz: %v", err)
	}
	if _, err := Read(bytes.NewReader(mkTar(t, file("random.txt", "x"))), ReadOptions{}); err == nil {
		t.Fatal("unknown format accepted")
	}
	// Inspecting writes nothing.
	b, h, d := sampleAccount(t)
	if res, err := Read(bytes.NewReader(write(t, ProductCPanel, b, h, d)), ReadOptions{}); err != nil || res.Files == 0 {
		t.Fatalf("inspect: %v", err)
	}
}

func TestPHPVersionNames(t *testing.T) {
	for in, want := range map[string]string{"ea-php81": "8.1", "alt-php74": "7.4", "php8.2": "8.2", "PHP 8.1": "8.1", "8.3.14": "8.3", "PHP-8_2": "", "": "", "inherit": ""} {
		if got := cpanelPHP(in); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
	if hestiaPHP("PHP-8_2") != "8.2" {
		t.Fatal("hestia backend name")
	}
}

func TestFormatNamesAndParse(t *testing.T) {
	b := &Bundle{Account: "alice", Owner: "seller"}
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if ArchiveName(ProductCPanel, b, now) != "cpmove-alice.tar.gz" || ArchiveName(ProductDirectAdmin, b, now) != "user.seller.alice.tar.gz" || ArchiveName(ProductNative, b, now) != "alice-backup-2026-12-14-100000.tar.zst" {
		t.Fatal("archive names")
	}
	for in, want := range map[string]Product{"whm": ProductCPanel, "DA": ProductDirectAdmin, "vestacp": ProductHestia, "": ProductAuto} {
		if got, err := ParseProduct(in); err != nil || got != want {
			t.Fatalf("%s -> %s %v", in, got, err)
		}
	}
	if _, err := ParseProduct("ispconfig"); err == nil {
		t.Fatal("unsupported product accepted")
	}
}

// The agent (crates/coco-agent-core/src/account_backup.rs) writes
// account.json in this shape, with nulls for unset values.
func TestAgentWrittenBundleParses(t *testing.T) {
	raw := `{"format_version":1,"source_product":"coco","created_at":1797199738,"account":"alice","owner":"seller",
	"plan":"starter","primary_domain":"example.com","password_hash":"$6$s$h","shell":"jailed","suspended":false,
	"php_version":"8.4","domains":[{"name":"example.com","kind":"main","docroot_rel":"public_html","php_version":null,
	"redirect_target":null,"force_https":false}],"mailboxes":[{"address":"info@example.com","password_hash":"{SHA512-CRYPT}$6$a$b","quota_mib":500}],
	"forwarders":[{"source":"@example.com","destinations":["info@example.com"]}],
	"databases":[{"engine":"mysql","name":"alice_wp","users":[{"name":"alice_wpu","host":"localhost","password_hash":"*ABC"}],"dump":"mysql/alice_wp.sql"}],
	"dns_zones":[],"tls":[],"cron":["*/15 * * * * /usr/bin/php8.4 cron.php"],"ftp":[{"login":"deploy","password_hash":"$6$f$g","dir_rel":"public_html"}],
	"warnings":["cron job b uses a systemd schedule"]}`
	var b Bundle
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		t.Fatal(err)
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := Write(&out, WriteOptions{Product: ProductCPanel, Bundle: &b}); err != nil {
		t.Fatalf("agent bundle cannot be written as cPanel: %v", err)
	}
}
