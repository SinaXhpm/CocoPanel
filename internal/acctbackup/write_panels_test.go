package acctbackup

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/migration"
)

// tarEntry is one member of an archive a writer made.
type tarEntry struct {
	hdr  *tar.Header
	body string
}

// tarEntries lists an archive's members in order.
func tarEntries(t *testing.T, arc []byte) []tarEntry {
	t.Helper()
	plain, done, err := decompress(bytes.NewReader(arc))
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	tr := tar.NewReader(plain)
	var out []tarEntry
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, tarEntry{h, string(body)})
	}
}

func entryMap(es []tarEntry) map[string]tarEntry {
	m := map[string]tarEntry{}
	for _, e := range es {
		m[e.hdr.Name] = e
	}
	return m
}

func forwarderMap(fs []Forwarder) map[string]string {
	m := map[string]string{}
	for _, f := range fs {
		m[f.Source] = strings.Join(f.Destinations, ",")
	}
	return m
}

func siteMap(ds []Domain) map[string]string {
	m := map[string]string{}
	for _, d := range ds {
		m[d.Kind+":"+d.Name] = d.DocrootRel + " " + d.PHPVersion
	}
	return m
}

func writeWithStats(t *testing.T, p Product, b *Bundle, home, dumps string) ([]byte, *WriteStats) {
	t.Helper()
	var buf bytes.Buffer
	st, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps, Now: time.Unix(1765000000, 0)})
	if err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return buf.Bytes(), st
}

// Archives inside a backup are written in TempDir first, not in the
// system's temporary folder, which is in memory in the agent's jobs.
func TestNestedArchivesUseTheTempDir(t *testing.T) {
	for _, p := range []Product{ProductDirectAdmin, ProductHestia} {
		b, home, dumps := sampleAccount(t)
		var buf bytes.Buffer
		missing := filepath.Join(t.TempDir(), "missing")
		if _, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps, TempDir: missing}); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Fatalf("%s: a temporary folder that is not there: %v", p, err)
		}
		tmp := t.TempDir()
		buf.Reset()
		if _, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps, TempDir: tmp}); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
			t.Fatalf("%s left %v behind (%v)", p, left, err)
		}
	}
}

// The agent keeps mailbox hashes as Dovecot does, with their scheme
// ("{SHA512-CRYPT}$6$..."). Hestia and CyberPanel backups of them keep the
// passwords: these writers used to lock every such mailbox.
func TestPanelWritersTakeDovecotSchemes(t *testing.T) {
	for _, p := range []Product{ProductHestia, ProductCyberPanel} {
		b, home, dumps := sampleAccount(t)
		b.Mailboxes[0].PasswordHash = "{SHA512-CRYPT}" + sha512Hash
		arc, st := writeWithStats(t, p, b, home, dumps)
		for _, w := range st.Warnings {
			if strings.Contains(w, "locked") {
				t.Fatalf("%s: %s", p, w)
			}
		}
		res, _, _ := readInto(t, arc, ProductAuto)
		if len(res.Bundle.Mailboxes) != 1 || res.Bundle.Mailboxes[0].PasswordHash != sha512Hash {
			t.Fatalf("%s: mailboxes %+v", p, res.Bundle.Mailboxes)
		}
	}
}

// ---------- Hestia ----------

func TestHestiaRoundTrip(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	chain, _ := testCert(t, "Test Intermediate CA")
	b.TLS[0].ChainPEM = chain
	arc := write(t, ProductHestia, b, home, dumps)
	if bytes.HasPrefix(arc, magicGzip) || bytes.HasPrefix(arc, magicZstd) {
		t.Fatal("v-restore-user reads a plain tar only")
	}
	res, home2, dumps2 := readInto(t, arc, ProductAuto)
	if res.Product != ProductHestia {
		t.Fatalf("detected %s", res.Product)
	}
	g := res.Bundle
	if g.Account != "alice" || g.PrimaryDomain != "example.com" || g.PHPVersion != "8.3" || g.PasswordHash != sha512Hash ||
		g.Plan != "starter" || g.ContactEmail != "alice@example.org" {
		t.Fatalf("account: %+v", g)
	}
	// Hestia has no subdomains: blog.example.com is a web domain of its own,
	// served from the main site's folder.
	wantSites := map[string]string{
		"main:example.com":       "web/example.com/public_html 8.3",
		"addon:shop.example.net": "web/shop.example.net/public_html 8.2",
		"addon:blog.example.com": "web/example.com/public_html/blog 8.3",
		"alias:example.org":      "web/example.com/public_html ",
	}
	if got := siteMap(g.Domains); !reflect.DeepEqual(got, wantSites) {
		t.Fatalf("domains %v, want %v", got, wantSites)
	}
	// sales@ comes back from the mailbox's ALIAS, the catch-all from
	// CATCHALL.
	if !reflect.DeepEqual(g.Mailboxes, b.Mailboxes) || !reflect.DeepEqual(forwarderMap(g.Forwarders), forwarderMap(b.Forwarders)) {
		t.Fatalf("mail: %+v %+v", g.Mailboxes, g.Forwarders)
	}
	if !reflect.DeepEqual(g.Databases, b.Databases) || !reflect.DeepEqual(g.Cron, b.Cron) {
		t.Fatalf("databases or cron: %+v %q", g.Databases, g.Cron)
	}
	if want := []FTPAccount{{Login: "alice_deploy", PasswordHash: sha512Hash, DirRel: "web/example.com/public_html"}}; !reflect.DeepEqual(g.FTP, want) {
		t.Fatalf("ftp %+v", g.FTP)
	}
	if len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" || g.TLS[0].CertPEM != b.TLS[0].CertPEM || g.TLS[0].KeyPEM != b.TLS[0].KeyPEM || g.TLS[0].ChainPEM != chain {
		t.Fatalf("certificate and chain: %+v", g.TLS)
	}
	if len(g.DNSZones) != 1 || !strings.Contains(g.DNSZones[0].Zone, "IN\tA\t192.0.2.10") || !strings.Contains(g.DNSZones[0].Zone, "www\t3600\tIN\tCNAME\texample.com.") {
		t.Fatalf("zone %+v", g.DNSZones)
	}
	files := readTree(t, home2)
	for p, want := range map[string]string{
		"web/example.com/public_html/index.php":       "<?php echo 'main';",
		"web/example.com/public_html/blog/index.html": "blog",
		"web/shop.example.net/public_html/index.html": "shop",
		"mail/example.com/info/cur/" + mdName:         "Subject: hi\n\nhello",
		"mail/example.com/info/.Sent/cur/2" + mdName:  "Subject: sent\n\nx",
		"notes/todo.txt":       "remember",
		".ssh/authorized_keys": b.SSHKeys[0] + "\n",
	} {
		if files[p] != want {
			t.Fatalf("%s = %q (files %v)", p, files[p], files)
		}
	}
	if _, ok := files[".coco-quarantine/1-abc.q"]; ok {
		t.Fatal("quarantine must not be backed up")
	}
	if runtime.GOOS != "windows" {
		if target, err := os.Readlink(filepath.Join(home2, "web", "example.com", "public_html", "home.php")); err != nil || target != "index.php" {
			t.Fatalf("symlink not kept: %q %v", target, err)
		}
	}
	if readTree(t, dumps2)["mysql/alice_wp.sql"] != readTree(t, dumps)["mysql/alice_wp.sql"] {
		t.Fatal("dump differs")
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	if len(plan.Report.Holds) != 0 {
		t.Fatalf("holds: %v", plan.Report.Holds)
	}
}

func TestHestiaArchiveLayout(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	now := time.Unix(1765000000, 0)
	if got := ArchiveName(ProductHestia, b, now); got != "alice.2025-12-06_05-46-40.tar" {
		t.Fatalf("archive name %s", got)
	}
	es := tarEntries(t, write(t, ProductHestia, b, home, dumps))
	if es[0].hdr.Name != "./" {
		t.Fatalf("v-backup-user's archives start with ./: %s", es[0].hdr.Name)
	}
	m := entryMap(es)
	for _, name := range []string{"./hestia/user.conf", "./pam/passwd", "./web/example.com/hestia/web.conf", "./web/example.com/domain_data.tar.gz",
		"./dns/example.com/hestia/dns.conf", "./dns/example.com/hestia/example.com.conf", "./mail/example.com/hestia/mail.conf",
		"./mail/example.com/hestia/example.com.conf", "./mail/example.com/accounts.tar.gz", "./db/alice_wp/hestia/db.conf",
		"./db/alice_wp/alice_wp.mysql.sql.gz", "./cron/cron.conf", "./user_dir/notes.tar.gz", "./user_dir/.ssh.tar.gz"} {
		if _, ok := m[name]; !ok {
			t.Fatalf("missing %s", name)
		}
	}
	if !strings.Contains(m["./web/blog.example.com/hestia/web.conf"].body, "CUSTOM_DOCROOT='/home/alice/web/example.com/public_html/blog'") {
		t.Fatalf("blog.example.com: %s", m["./web/blog.example.com/hestia/web.conf"].body)
	}
	for _, e := range es {
		h := e.hdr
		// The archive is root's; the tarballs inside it are the user's, with
		// uid 1000 as pam/passwd names it.
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "root" {
			t.Fatalf("%s: %d/%d %s", h.Name, h.Uid, h.Gid, h.Uname)
		}
		if strings.HasSuffix(h.Name, ".conf") {
			if err := hestiaConfError(h.Name, e.body); err != nil {
				t.Fatal(err)
			}
		}
		if !strings.HasSuffix(h.Name, ".tar.gz") {
			continue
		}
		for _, in := range tarEntries(t, []byte(e.body)) {
			ih := in.hdr
			if ih.Uid != hestiaUID || ih.Gid != hestiaUID || ih.Uname != "alice" || ih.Gname != "alice" {
				t.Fatalf("%s in %s: %d/%d %s/%s", ih.Name, h.Name, ih.Uid, ih.Gid, ih.Uname, ih.Gname)
			}
			// A link's own mode is always 0777 and means nothing.
			if ih.Typeflag != tar.TypeSymlink && ih.Mode&^0o775 != 0 {
				t.Fatalf("%s in %s: mode %o", ih.Name, h.Name, ih.Mode)
			}
		}
	}
	if pw := m["./pam/passwd"].body; pw != "alice:x:1000:1000::/home/alice:/usr/sbin/nologin\n" {
		t.Fatalf("pam/passwd %q", pw)
	}
}

// Hestia up to 1.9.4 runs every record through eval as root on restore, so
// nothing taken from the account may carry shell text into its files.
func TestHestiaWriterKeepsShellOutOfItsFiles(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	b.DNSZones = []DNSZone{
		{Domain: "example.com", Zone: "$TTL 3600\n" +
			"@ IN SOA ns1.example.com`id`. hostmaster.example.com. 7 3600 600 86400 300\n" +
			"@ IN NS ns2.example.net.\n" +
			"@ IN A 192.0.2.10\n" +
			"tick IN TXT \"a`touch /tmp/pwned`b\"\n" +
			"inj IN TXT \"x\\$(id)\"\n" +
			"esc IN TXT \"a\\\"b\"\n" +
			"quote IN TXT \"it's\"\n" +
			"@ IN CAA 0 issue \"ca`id`.example\"\n" +
			"@ IN CAA 0 issue \"letsencrypt.org\"\n"},
		{Domain: "Example.net", Zone: "@ IN A 192.0.2.11\n"},
	}
	b.Cron = []string{
		"* * * * * echo `id` > /tmp/secret-token-1",
		"0 * * * * printf 'a\\nb' secret-token-2",
		"0 1 * * * echo 'it works'",
		"@reboot /usr/local/bin/backup.sh --password=secret-token-3",
		"5\v4 * * *\techo other white space",
	}
	b.Mailboxes = append(b.Mailboxes, Mailbox{Address: "shout@Example.com", PasswordHash: sha512Hash})
	b.Forwarders[1].Destinations = []string{"|/bin/sh@example.com"}
	b.Forwarders = append(b.Forwarders,
		Forwarder{Source: "pipe@example.com", Destinations: []string{"|/usr/bin/evil@example.com", "/tmp/x@example.com", "boss@example.org"}},
		Forwarder{Source: "info@example.com", Destinations: []string{"info@example.com", "boss@example.org"}},
	)
	arc, st := writeWithStats(t, ProductHestia, b, home, dumps)
	warnings := strings.Join(st.Warnings, "\n")
	m := entryMap(tarEntries(t, arc))
	for name, e := range m {
		if strings.HasSuffix(name, ".conf") && strings.ContainsAny(e.body, "`\\|") {
			t.Fatalf("%s holds shell text:\n%s", name, e.body)
		}
	}
	if _, ok := m["./dns/Example.net/hestia/dns.conf"]; ok || !strings.Contains(warnings, `the DNS zone "Example.net" was left out`) {
		t.Fatalf("a zone whose name is not in normal form must be left out: %s", warnings)
	}
	if conf := m["./dns/example.com/hestia/dns.conf"].body; !strings.Contains(conf, "SOA='ns2.example.net'") {
		t.Fatalf("SOA must fall back to a name server: %s", conf)
	}
	records := m["./dns/example.com/hestia/example.com.conf"].body
	if !strings.Contains(records, `VALUE='"it%quote%s"'`) || !strings.Contains(records, `VALUE='0 issue "letsencrypt.org"'`) ||
		strings.Contains(records, "RECORD='tick'") || strings.Contains(records, "RECORD='inj'") || strings.Contains(records, "RECORD='esc'") {
		t.Fatalf("records:\n%s", records)
	}
	for _, w := range []string{"tick.example.com TXT (a backslash or backquote)", "inj.example.com TXT", "esc.example.com TXT", "example.com CAA (a backslash or backquote)"} {
		if !strings.Contains(warnings, w) {
			t.Fatalf("no warning for %s: %s", w, warnings)
		}
	}
	cron := m["./cron/cron.conf"].body
	if strings.Count(cron, "JOB=") != 2 || !strings.Contains(cron, "CMD='echo %quote%it works%quote%'") ||
		!strings.Contains(cron, "MIN='5' HOUR='4' DAY='*' MONTH='*' WDAY='*' CMD='echo other white space'") {
		t.Fatalf("cron.conf:\n%s", cron)
	}
	if strings.Contains(warnings, "secret-token") || !strings.Contains(warnings, `"@reboot" running "backup.sh"`) ||
		!strings.Contains(warnings, `"* * * * *" running "echo"`) || !strings.Contains(warnings, `"0 * * * *" running "printf"`) {
		t.Fatalf("cron warnings must name the schedule and program only: %s", warnings)
	}
	mailConf, accounts := m["./mail/example.com/hestia/mail.conf"].body, m["./mail/example.com/hestia/example.com.conf"].body
	if !strings.Contains(mailConf, "CATCHALL=''") || !strings.Contains(accounts, "ACCOUNT='pipe' ALIAS='' AUTOREPLY='no' FWD='boss@example.org' FWD_ONLY='yes'") ||
		!strings.Contains(accounts, "ACCOUNT='info' ALIAS='sales' AUTOREPLY='no' FWD='boss@example.org' FWD_ONLY='no'") {
		t.Fatalf("mail:\n%s\n%s", mailConf, accounts)
	}
	for _, w := range []string{"pipe@example.com → |/usr/bin/evil@example.com", "pipe@example.com → /tmp/x@example.com", "@example.com → |/bin/sh@example.com", "shout@Example.com"} {
		if !strings.Contains(warnings, w) {
			t.Fatalf("no warning for %s: %s", w, warnings)
		}
	}

	// Read back, a forwarder that keeps a copy keeps it and one that does
	// not still does not.
	res, _, _ := readInto(t, arc, ProductHestia)
	want := map[string]string{
		"info@example.com": "info@example.com,boss@example.org", "pipe@example.com": "boss@example.org", "sales@example.com": "info@example.com",
	}
	if got := forwarderMap(res.Bundle.Forwarders); !reflect.DeepEqual(got, want) {
		t.Fatalf("forwarders read back %v, want %v", got, want)
	}
	if len(res.Bundle.Mailboxes) != 1 || !slices.ContainsFunc(res.Bundle.Cron, func(c string) bool { return c == "0 1 * * * echo 'it works'" }) {
		t.Fatalf("read back: %+v %q", res.Bundle.Mailboxes, res.Bundle.Cron)
	}
}

func TestHestiaConfCheck(t *testing.T) {
	for _, good := range []string{"", "A='x'\n", "A='' B='y z$\"%quote%,:'\nC='1'\n", "A='tab\there'\n"} {
		if err := hestiaConfError("x.conf", good); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		"A='x'", "A='x'\n\nB='y'\n", "\n",
		"A='x`id`'\n", "A='x\\$(id)'\n", "A='x\x01'\n", "A='\xff'\n", "A='x\u0085'\n",
		"A='x' B='y\n", "a='x'\n", "A=x\n", "A='x'B='y'\n", "A='x'  B='y'\n", "A='x' \n", " A='x'\n",
	} {
		if err := hestiaConfError("x.conf", bad); err == nil {
			t.Fatalf("%q passed", bad)
		}
	}
}

func TestHestiaDropsLinksLeavingTheirFolder(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	// domain_data.tar.gz unpacks into web/example.com/ and user_dir's
	// tarballs into the home.
	for name, target := range map[string]string{
		"public_html/etc":  "/etc",
		"public_html/up":   "../../x",
		"public_html/near": "../shop",
		"public_html/same": "index.php",
		"notes/out":        "../../etc",
	} {
		if err := os.Symlink(target, filepath.Join(home, filepath.FromSlash(name))); err != nil {
			t.Skipf("cannot make symlinks here: %v", err)
		}
	}
	want := map[string]string{"./public_html/same": "index.php"}
	dropped := "4 symbolic links were left out"
	if runtime.GOOS != "windows" {
		// Windows reads link targets back with backslashes, which are never
		// kept.
		want["./public_html/near"] = "../shop"
		want["./public_html/home.php"] = "index.php" // made by sampleAccount
		dropped = "3 symbolic links were left out"
	}
	arc, st := writeWithStats(t, ProductHestia, b, home, dumps)
	if !slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.HasPrefix(w, dropped) }) {
		t.Fatalf("warnings %q", st.Warnings)
	}
	m := entryMap(tarEntries(t, arc))
	links := map[string]string{}
	for _, name := range []string{"./web/example.com/domain_data.tar.gz", "./user_dir/notes.tar.gz"} {
		for _, e := range tarEntries(t, []byte(m[name].body)) {
			if e.hdr.Typeflag == tar.TypeSymlink {
				links[e.hdr.Name] = e.hdr.Linkname
			}
		}
	}
	if !reflect.DeepEqual(links, want) {
		t.Fatalf("links %v, want %v", links, want)
	}
}

func TestHestiaRefusesNamesNotInNormalForm(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	b.Domains[1].Name = "Shop.example.net"
	var buf bytes.Buffer
	if _, err := Write(&buf, WriteOptions{Product: ProductHestia, Bundle: b, HomeDir: home, DumpDir: dumps}); err == nil || !strings.Contains(err.Error(), "normal form") {
		t.Fatalf("err %v", err)
	}
}

// ---------- CyberPanel ----------

func TestCyberPanelRoundTrip(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	// Windows may not allow links.
	linked := os.Symlink("todo.txt", filepath.Join(home, "notes", "latest")) == nil
	now := time.Unix(1765000000, 0)
	if got := ArchiveName(ProductCyberPanel, b, now); got != "backup-example.com-12.06.2025_05-46-40.tar.gz" {
		t.Fatalf("archive name %s", got)
	}
	arc := write(t, ProductCyberPanel, b, home, dumps)
	if !bytes.HasPrefix(arc, magicGzip) {
		t.Fatal("CyberPanel's backups are gzip tars")
	}
	res, home2, dumps2 := readInto(t, arc, ProductAuto)
	if res.Product != ProductCyberPanel {
		t.Fatalf("detected %s", res.Product)
	}
	g := res.Bundle
	if g.Account != "alice" || g.PrimaryDomain != "example.com" || g.PHPVersion != "8.3" {
		t.Fatalf("account: %+v", g)
	}
	wantSites := map[string]string{
		"main:example.com":       "public_html 8.3",
		"addon:shop.example.net": "shop 8.2",
		"addon:blog.example.com": "public_html/blog 8.3",
		"alias:example.org":      "public_html ",
	}
	if got := siteMap(g.Domains); !reflect.DeepEqual(got, wantSites) {
		t.Fatalf("domains %v, want %v", got, wantSites)
	}
	// CyberPanel's backups have no mailbox quotas.
	if want := []Mailbox{{Address: "info@example.com", PasswordHash: sha512Hash}}; !reflect.DeepEqual(g.Mailboxes, want) {
		t.Fatalf("mailboxes %+v", g.Mailboxes)
	}
	if !reflect.DeepEqual(g.Databases, b.Databases) || readTree(t, dumps2)["mysql/alice_wp.sql"] != readTree(t, dumps)["mysql/alice_wp.sql"] {
		t.Fatalf("databases %+v", g.Databases)
	}
	if len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" || g.TLS[0].CertPEM != b.TLS[0].CertPEM || g.TLS[0].KeyPEM != b.TLS[0].KeyPEM {
		t.Fatalf("certificate: %+v", g.TLS)
	}
	if len(g.DNSZones) != 1 || !strings.Contains(g.DNSZones[0].Zone, "IN\tA\t192.0.2.10") || !strings.Contains(g.DNSZones[0].Zone, "IN\tCNAME\texample.com.") {
		t.Fatalf("zone %+v", g.DNSZones)
	}
	// The whole home comes back where it was, the main domain's mail too.
	// The SSH keys travel as the home's .ssh/authorized_keys.
	src, dst := readTree(t, home), readTree(t, home2)
	delete(src, ".coco-quarantine/1-abc.q")
	src[".ssh/authorized_keys"] = b.SSHKeys[0] + "\n"
	if !reflect.DeepEqual(src, dst) {
		t.Fatalf("files differ:\n got %v\nwant %v", dst, src)
	}
	if linked {
		if target, err := os.Readlink(filepath.Join(home2, "notes", "latest")); err != nil || target != "todo.txt" {
			t.Fatalf("symlink not kept: %q %v", target, err)
		}
	}
	// CyberPanel's permission repair stops at a link right inside a site's
	// folder, such as the one sampleAccount makes, so the writer leaves it out.
	if _, err := os.Lstat(filepath.Join(home2, "public_html", "home.php")); err == nil {
		t.Fatal("a link right inside public_html was packed")
	}
}

func TestCyberPanelArchiveLayout(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	es := tarEntries(t, write(t, ProductCyberPanel, b, home, dumps))
	if es[0].hdr.Name != "./meta.xml" {
		t.Fatalf("meta.xml first: %s", es[0].hdr.Name)
	}
	m := entryMap(es)
	for _, name := range []string{"./public_html/public_html/index.php", "./public_html/shop/index.html", "./public_html/notes/todo.txt",
		"./vmail/info/Maildir/cur/" + mdName, "./alice_wp.sql", "./example.com.fullchain.pem", "./example.com.privkey.pem"} {
		if _, ok := m[name]; !ok {
			t.Fatalf("missing %s", name)
		}
	}
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.Contains(n, ".coco-quarantine") {
			t.Fatalf("quarantine must not be backed up: %v", names)
		}
	}
}
