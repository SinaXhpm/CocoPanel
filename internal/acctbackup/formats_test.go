package acctbackup

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
)

// The archives below are built from the layouts the readers' sources
// describe (see cmd/coco-backup/README.md). No real Plesk, aaPanel or CWP
// backup was available, so these tests show the readers follow those
// descriptions, not that they read every real backup.

// ---------- helpers ----------

// has reports whether one of the notes contains all the parts.
func has(notes []string, parts ...string) bool {
	for _, n := range notes {
		found := true
		for _, p := range parts {
			found = found && strings.Contains(n, p)
		}
		if found {
			return true
		}
	}
	return false
}

// noSecrets fails if a password from the backup shows up in what is read,
// in what the planner gets, or in the planner's report.
func noSecrets(t *testing.T, res *ReadResult, secrets ...string) {
	t.Helper()
	inputs := PlannerInputs(res)
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: inputs}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	for _, v := range []any{res, inputs, plan.Report} {
		raw, _ := json.Marshal(v)
		for _, s := range secrets {
			if bytes.Contains(raw, []byte(s)) {
				t.Fatalf("the secret %q leaked into %T", s, v)
			}
		}
	}
}

// sha512Of reports whether hash is the SHA-512 crypt hash of pw.
func sha512Of(hash, pw string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 5 || parts[1] != "6" {
		return false
	}
	rounds, err := strconv.Atoi(strings.TrimPrefix(parts[2], "rounds="))
	if err != nil {
		return false
	}
	h, err := agentclient.SHA512Crypt(pw, parts[3], rounds)
	return err == nil && h == hash
}

func dryRun(t *testing.T, res *ReadResult) migration.DryRunReport {
	t.Helper()
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil {
		t.Fatalf("planner: %v", err)
	}
	return plan.Report
}

func inspect(t *testing.T, archive []byte, product Product) *ReadResult {
	t.Helper()
	res, err := Read(bytes.NewReader(archive), ReadOptions{Product: product})
	if err != nil {
		t.Fatalf("inspect %s: %v", product, err)
	}
	return res
}

// readErr reads an archive into fresh directories and returns the error.
func readErr(t *testing.T, archive []byte, opt ReadOptions) error {
	t.Helper()
	sink, err := NewSink(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	opt.Sink = sink
	_, err = Read(bytes.NewReader(archive), opt)
	return err
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func ent2(name string, typ byte, link string) ent {
	return ent{name: name, typ: typ, link: link, mode: 0o644}
}

// ---------- Plesk ----------

const pleskTS = "2412011200"

// pleskArc packs entries as one of the zstd tars of a Plesk backup.
func pleskArc(t *testing.T, name string, entries ...ent) ent {
	return file(name, string(zst(t, mkTar(t, entries...))))
}

// pleskRich is the description of a subscription with most of what Plesk
// keeps, in the element names of plesk.xsd and pmm-common.xsd.
const pleskRich = `<?xml version="1.0" encoding="UTF-8"?>
<migration-dump agent-name="PleskX" dump-version="18.0.65" content-included="true" dump-format="panel">
 <dump-info><os-description type="unix" version="Debian 12"/></dump-info>
 <domain name="example.com" guid="d-1" www="true">
  <preferences>
   <domain-alias name="example.org" mail="true" web="true" dns="true"><status><enabled/></status>
    <dns-zone type="master"><status><enabled/></status><dnsrec type="A" src="example.org." dst="192.0.2.10"/></dns-zone>
   </domain-alias>
   <domain-alias name="old.example.org" mail="false" web="true" dns="false"><status><disabled-by name="admin"/></status></domain-alias>
  </preferences>
  <properties>
   <webspace-status><enabled/></webspace-status>
   <status><enabled/></status>
   <dns-zone type="master" serial-format="YYYYMMDDNN"><status><enabled/></status>
    <dns-zone-param name="ttl" unit="second" value="3600"/>
    <dnsrec type="A" src="example.com." dst="192.0.2.10"/>
    <dnsrec type="A" src="www.example.com." dst="192.0.2.10"/>
    <dnsrec type="AAAA" src="example.com." dst="2001:db8::10"/>
    <dnsrec type="CNAME" src="ftp.example.com." dst="example.com."/>
    <dnsrec type="MX" src="example.com." dst="mail.example.com." opt="10"/>
    <dnsrec type="TXT" src="example.com." dst="v=spf1 +a +mx -all"/>
    <dnsrec type="SRV" src="_sip._tcp.example.com." dst="sip.example.com." opt="0 5 5060"/>
    <dnsrec type="A" src="other.net." dst="192.0.2.66"/>
    <dnsrec type="A" src="bad.example.com." dst="not-an-address"/>
   </dns-zone>
  </properties>
  <mailsystem>
   <content><cid type="domainmail" path=""><content-file>backup_domainmail_2412011200.tzst</content-file></cid></content>
   <properties><status><enabled/></status></properties>
   <mailusers>
    <mailuser name="info" mailbox-quota="104857600" forwarding-enabled="true">
     <properties><password type="plain" encoding="base64">{{MAILPW}}</password></properties>
     <preferences><mailbox enabled="true" type="mdir"/><alias>sales</alias><forwarding>boss@example.net</forwarding></preferences>
    </mailuser>
    <mailuser name="team" forwarding-enabled="true">
     <properties><password type="empty"/></properties>
     <preferences><mailbox enabled="false" type="mdir"/><forwarding>a@example.net</forwarding><forwarding>b@example.net</forwarding></preferences>
    </mailuser>
   </mailusers>
   <preferences><catch-all>info@example.com</catch-all></preferences>
  </mailsystem>
  <databases>
   <database name="exuser_wp" type="mysql" version="10.11">
    <content><cid type="sqldump" path="databases/exuser_wp_1"><content-file>backup_sqldump_2412011200.tzst</content-file></cid></content>
    <dbuser name="exuser_wpu"><password type="plain">db-secret-1</password><accesshost>localhost</accesshost></dbuser>
   </database>
  </databases>
  <certificates><certificate name="cert-1"><certificate-data>{{CERT}}</certificate-data><private-key>{{KEY}}</private-key></certificate></certificates>
  <phosting www-root="/var/www/vhosts/example.com/httpdocs">
   <content><cid type="user-data" path=""><content-file>backup_user-data_2412011200.tzst</content-file></cid></content>
   <preferences>
    <sysuser name="exuser" home="/var/www/vhosts/example.com" shell="/bin/false">
     <password type="plain">acct-secret-1</password>
     <cron encoding="base64">{{CRON}}</cron>
     <scheduled-tasks>
      <scheduled-task is-active="true" type="exec" command="/usr/bin/php" arguments="/var/www/vhosts/example.com/httpdocs/job.php" minute="0" hour="3" day-of-month="*" month="*" day-of-week="*" notify="ignore" email-type="default" email="" period="0"/>
      <scheduled-task is-active="true" type="http" command="https://example.com/cron?key=task-secret-1" arguments="" minute="*/10" hour="*" day-of-month="*" month="*" day-of-week="*" notify="ignore" email-type="default" email="" period="0"/>
      <scheduled-task is-active="false" type="exec" command="/bin/true" arguments="" minute="0" hour="0" day-of-month="*" month="*" day-of-week="*" notify="ignore" email-type="default" email="" period="0"/>
     </scheduled-tasks>
    </sysuser>
    <pdir name="private"/>
   </preferences>
   <limits-and-permissions><scripting php="true" php_handler_id="plesk-php82-fpm"/></limits-and-permissions>
   <ftpusers><ftpuser name="deploy"><sysuser name="deploy" home="/var/www/vhosts/example.com/httpdocs/uploads"><password type="encrypted">{{FTPHASH}}</password></sysuser></ftpuser></ftpusers>
   <subdomains><subdomain name="blog" www-root="/var/www/vhosts/example.com/blog.example.com"/></subdomains>
   <sites>
    <site name="shop.net" guid="s-1" parent-domain-name="example.com">
     <properties><status><enabled/></status></properties>
     <mailsystem>
      <content><cid type="domainmail" path="sites/shop.net"><content-file>backup_domainmail_2412011200.tzst</content-file></cid></content>
      <properties><status><enabled/></status></properties>
      <mailusers><mailuser name="orders" forwarding-enabled="false"><properties><password type="sym">c2VhbGVk</password></properties><preferences><mailbox enabled="true" type="mdir"/></preferences></mailuser></mailusers>
     </mailsystem>
     <phosting www-root="/var/www/vhosts/example.com/shop.net"><limits-and-permissions><scripting php_handler_id="plesk-php74-fastcgi"/></limits-and-permissions></phosting>
    </site>
    <site name="bücher.example" guid="s-2" parent-domain-name="example.com">
     <properties><status><enabled/></status></properties>
     <phosting www-root="/var/www/vhosts/example.com/xn--bcher-kva.example"/>
    </site>
    <site name="go.example.com" guid="s-3" parent-domain-name="example.com">
     <properties><status><enabled/></status></properties>
     <shosting><url>https://example.com/landing</url></shosting>
    </site>
    <site name="off.example.net" guid="s-4" parent-domain-name="example.com">
     <properties><status><disabled-by name="admin"/></status></properties>
     <phosting www-root="/var/www/vhosts/example.com/off.example.net"/>
    </site>
   </sites>
  </phosting>
 </domain>
</migration-dump>`

func pleskRichXML(t *testing.T) string {
	cert, key := testCert(t, "example.com", "www.example.com")
	cron := "MAILTO=\"\"\n*/5 * * * * /usr/bin/php /var/www/vhosts/example.com/httpdocs/cron.php\n"
	return strings.NewReplacer("{{CERT}}", cert, "{{KEY}}", key, "{{CRON}}", b64(cron),
		"{{MAILPW}}", b64("mail-secret-1"), "{{FTPHASH}}", sha512Hash).Replace(pleskRich)
}

// pleskRichArchive is a one-subscription backup as Plesk exports it: a
// plain tar of compressed archives, with the description last.
func pleskRichArchive(t *testing.T, prefix string) []byte {
	return mkTar(t,
		dir(prefix+".discovered/"+pleskTS+"_backup/"),
		pleskArc(t, prefix+"backup_user-data_"+pleskTS+".tzst",
			dir("httpdocs/"),
			file("httpdocs/index.php", "<?php echo 'plesk';"),
			file("httpdocs/uploads/readme.txt", "uploads"),
			link("httpdocs/ok.php", "index.php"),
			link("httpdocs/evil", "../../../../etc/passwd"),
			ent2("httpdocs/dev", tar.TypeChar, ""),
			file("blog.example.com/index.html", "blog"),
			file("shop.net/index.php", "shop"),
			file("xn--bcher-kva.example/index.html", "buecher"),
		),
		pleskArc(t, prefix+"backup_apache-files_"+pleskTS+".tzst", file("httpdocs/cache/page.html", "cached")),
		pleskArc(t, prefix+"backup_conf_"+pleskTS+".tzst", file("conf/vhost.conf", "ignored")),
		pleskArc(t, prefix+"backup_domainmail_"+pleskTS+".tzst",
			file("info/Maildir/cur/1"+mdName, "hello"),
			file("info/Maildir/.Sent/cur/2"+mdName, "sent"),
			file("info/Maildir/dovecot-uidlist", "3 V1 N3\n"),
			file("info/Maildir/dovecot.index.cache", "cache"),
			link("info/Maildir/cur/evil", "/etc/passwd"),
			file("info/.qmail", "| true\n"),
			file("info/@attachments/x", "x"),
			file("ghost/Maildir/cur/3"+mdName, "nobody's"),
		),
		pleskArc(t, prefix+"databases/exuser_wp_1/backup_sqldump_"+pleskTS+".tzst", file("exuser_wp.sql", "CREATE TABLE p (id int);\n")),
		pleskArc(t, prefix+"sites/shop.net/backup_domainmail_"+pleskTS+".tzst", file("orders/Maildir/new/4"+mdName, "order")),
		pleskArc(t, prefix+"sites/off.example.net/backup_domainmail_"+pleskTS+".tzst", file("boss/Maildir/cur/5"+mdName, "off")),
		file(prefix+"backup_info_"+pleskTS+".xml", pleskRichXML(t)),
		file(prefix+"dump-header", "signature"),
	)
}

func TestPleskSubscription(t *testing.T) {
	arc := pleskRichArchive(t, "")
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if res.Product != ProductPlesk || g.SourceProduct != "plesk" || g.SourceVersion != "18.0.65" {
		t.Fatalf("product: %s %+v", res.Product, g)
	}
	if g.Account != "exuser" || g.PrimaryDomain != "example.com" || g.Shell != "none" || g.PHPVersion != "8.2" || !sha512Of(g.PasswordHash, "acct-secret-1") {
		t.Fatalf("account: %+v", g)
	}
	want := []string{"addon:shop.net", "addon:xn--bcher-kva.example", "alias:example.org", "main:example.com", "redirect:go.example.com", "subdomain:blog.example.com"}
	if !reflect.DeepEqual(names(g.Domains), want) {
		t.Fatalf("domains: %v", names(g.Domains))
	}
	docroots := map[string]string{}
	for _, d := range g.Domains {
		docroots[d.Name] = d.DocrootRel + " " + d.PHPVersion + " " + d.RedirectTarget
	}
	for name, w := range map[string]string{
		"example.com": "httpdocs 8.2 ", "example.org": "httpdocs  ", "blog.example.com": "blog.example.com 8.2 ",
		"shop.net": "shop.net 7.4 ", "xn--bcher-kva.example": "xn--bcher-kva.example 8.2 ", "go.example.com": "  https://example.com/landing",
	} {
		if docroots[name] != w {
			t.Fatalf("%s: %q, want %q", name, docroots[name], w)
		}
	}

	// Mail: hashed plain passwords, sealed ones left empty and held.
	if len(g.Mailboxes) != 2 || g.Mailboxes[0].Address != "info@example.com" || g.Mailboxes[0].QuotaMiB != 100 || !sha512Of(g.Mailboxes[0].PasswordHash, "mail-secret-1") {
		t.Fatalf("mailboxes: %+v", g.Mailboxes)
	}
	if g.Mailboxes[1].Address != "orders@shop.net" || g.Mailboxes[1].PasswordHash != "" {
		t.Fatalf("sealed mailbox: %+v", g.Mailboxes[1])
	}
	fwd := map[string][]string{}
	for _, f := range g.Forwarders {
		fwd[f.Source] = f.Destinations
	}
	if !reflect.DeepEqual(fwd, map[string][]string{
		"sales@example.com": {"info@example.com"},
		"info@example.com":  {"info@example.com", "boss@example.net"},
		"team@example.com":  {"a@example.net", "b@example.net"},
		"@example.com":      {"info@example.com"},
	}) {
		t.Fatalf("forwarders: %v", fwd)
	}

	// Databases, with the dump the description names.
	sum := sha1.Sum([]byte("db-secret-1"))
	sum = sha1.Sum(sum[:])
	native := "*" + strings.ToUpper(hex.EncodeToString(sum[:]))
	if len(g.Databases) != 1 || g.Databases[0].Name != "exuser_wp" || g.Databases[0].Dump != "plesk/0.sql" ||
		!reflect.DeepEqual(g.Databases[0].Users, []DBUser{{Name: "exuser_wpu", Host: "localhost", PasswordHash: native}}) {
		t.Fatalf("databases: %+v", g.Databases)
	}
	if len(res.Dumps) != 1 || res.Dumps[0].Name != "exuser_wp" || readTree(t, dumps)["plesk/0.sql"] != "CREATE TABLE p (id int);\n" {
		t.Fatalf("dumps: %+v %v", res.Dumps, readTree(t, dumps))
	}
	if _, err := os.Stat(filepath.Join(dumps, "plesk-mail")); !os.IsNotExist(err) {
		t.Fatalf("the mail waiting room was not cleaned up: %v", err)
	}

	// DNS, certificates, cron and FTP.
	if len(g.DNSZones) != 2 || g.DNSZones[1].Domain != "example.com" {
		t.Fatalf("zones: %+v", g.DNSZones)
	}
	zone := g.DNSZones[1].Zone
	for _, line := range []string{"$ORIGIN example.com.", "$TTL 3600", "@\tIN\tA\t192.0.2.10", "www\tIN\tA\t192.0.2.10", "@\tIN\tAAAA\t2001:db8::10",
		"ftp\tIN\tCNAME\texample.com.", "@\tIN\tMX\t10 mail.example.com.", "@\tIN\tTXT\t\"v=spf1 +a +mx -all\""} {
		if !strings.Contains(zone, line+"\n") {
			t.Fatalf("zone lacks %q:\n%s", line, zone)
		}
	}
	if strings.Contains(zone, "other.net") || strings.Contains(zone, "not-an-address") || strings.Contains(zone, "SRV") {
		t.Fatalf("zone kept records it should not:\n%s", zone)
	}
	if len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" {
		t.Fatalf("tls: %+v", g.TLS)
	}
	if !reflect.DeepEqual(g.Cron, []string{"*/5 * * * * /usr/bin/php /var/www/vhosts/example.com/httpdocs/cron.php", "0 3 * * * /usr/bin/php /var/www/vhosts/example.com/httpdocs/job.php"}) {
		t.Fatalf("cron: %q", g.Cron)
	}
	if !reflect.DeepEqual(g.FTP, []FTPAccount{{Login: "deploy", PasswordHash: sha512Hash, DirRel: "httpdocs/uploads"}}) {
		t.Fatalf("ftp: %+v", g.FTP)
	}

	// What could not move is reported.
	for _, w := range [][]string{
		{"mail for the domain alias example.org"},
		{"old.example.org", "turned off"},
		{"info@example.com", "keep a copy"},
		{"ghost@example.com", "no mail account"},
		{"DNS zone of example.com", "SRV records", "records for names outside the zone or not valid", "unreadable A records"},
		{"1 scheduled task(s) that fetch a URL"},
		{"1 scheduled task(s) turned off"},
		{"/var/www/vhosts", "/home/exuser"},
		{"not carried over from the Plesk backup: web server settings"},
		{".qmail and @attachments"},
	} {
		if !has(g.Warnings, w...) {
			t.Fatalf("no warning with %q in %q", w, g.Warnings)
		}
	}
	if len(g.Holds) != 3 || !has(g.Holds, "mailbox orders@shop.net", "encrypted") || !has(g.Holds, "off.example.net", "turned off") || !has(g.Holds, `"private"`, "would become public") {
		t.Fatalf("holds: %q", g.Holds)
	}

	// Files, and mail placed under each domain once the description named it.
	files := readTree(t, home)
	for p, w := range map[string]string{
		"httpdocs/index.php": "<?php echo 'plesk';", "httpdocs/uploads/readme.txt": "uploads", "httpdocs/cache/page.html": "cached",
		"blog.example.com/index.html": "blog", "shop.net/index.php": "shop",
		"mail/example.com/info/cur/1" + mdName: "hello", "mail/example.com/info/.Sent/cur/2" + mdName: "sent",
		"mail/example.com/info/dovecot-uidlist": "3 V1 N3\n", "mail/shop.net/orders/new/4" + mdName: "order",
	} {
		if files[p] != w {
			t.Fatalf("%s = %q (files %v)", p, files[p], files)
		}
	}
	for p := range files {
		if strings.Contains(p, "off.example.net") || strings.Contains(p, "qmail") || strings.Contains(p, "dovecot.index") || strings.HasPrefix(p, "conf/") {
			t.Fatalf("%s should not be restored", p)
		}
	}
	if _, err := os.Lstat(filepath.Join(home, "httpdocs", "evil")); err == nil {
		t.Fatal("an escaping symlink was restored")
	}
	if res.Mail.Mailboxes != 3 || res.Mail.Messages != 4 || res.Mail.Folders != 1 || res.Mail.CacheDropped != 1 {
		t.Fatalf("mail summary: %+v", res.Mail)
	}
	noSecrets(t, res, "acct-secret-1", "mail-secret-1", b64("mail-secret-1"), "db-secret-1", "task-secret-1")

	// The planner gets every domain; aliases and the redirect show the main
	// site, and the reader's holds stop the move.
	r := dryRun(t, res)
	planned := map[string]string{}
	for _, d := range r.Domains {
		planned[d.Domain] = d.Kind + " " + d.DocrootRel
	}
	if !reflect.DeepEqual(planned, map[string]string{
		"example.com": "main httpdocs", "example.org": "alias httpdocs", "go.example.com": "alias httpdocs",
		"blog.example.com": "subdomain blog.example.com", "shop.net": "addon shop.net", "xn--bcher-kva.example": "addon xn--bcher-kva.example",
	}) {
		t.Fatalf("planned domains: %v", planned)
	}
	if r.ReadyToExecute || r.Account != "exuser" || !has(r.Holds, "off.example.net", "turned off") || !has(r.Holds, "orders@shop.net") ||
		!has(r.Warnings, "go.example.com redirects to https://example.com/landing", "alias of example.com") || len(r.Databases) != 1 || !r.Databases[0].HashPreserved {
		t.Fatalf("plan: ready=%v holds %q warnings %q databases %+v", r.ReadyToExecute, r.Holds, r.Warnings, r.Databases)
	}

	// An inspection reads the same, without writing anything.
	ins := inspect(t, arc, ProductAuto)
	if !reflect.DeepEqual(names(ins.Bundle.Domains), want) || !reflect.DeepEqual(ins.Bundle.Warnings, g.Warnings) ||
		!reflect.DeepEqual(ins.Bundle.Holds, g.Holds) || !reflect.DeepEqual(ins.Mail, res.Mail) || len(ins.Dumps) != 1 {
		t.Fatalf("inspection differs from the restore:\n%+v\n%+v\n%q", ins.Mail, res.Mail, ins.Bundle.Warnings)
	}
}

// A customer or server backup keeps each subscription in its own folder.
// Without content references, a dump belongs to the database its folder is
// named after; a dump no database claims is left out.
func TestPleskCustomerLayout(t *testing.T) {
	xml := `<migration-dump dump-version="17.8.11" content-included="true"><dump-info><os-description type="unix"/></dump-info>
<domain name="example.com"><properties><status><enabled/></status></properties>
<databases><database name="shop" type="mysql"><dbuser name="shopuser"><password type="encrypted">*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19</password></dbuser></database>
<database name="stats" type="postgresql"><dbuser name="statsuser"><password type="sym">eA==</password></dbuser></database></databases>
<phosting><preferences><sysuser name="Ex-User.1" home="/var/www/vhosts/example.com"><password type="empty"/></sysuser></preferences></phosting>
</domain></migration-dump>`
	sub := "resellers/r1/clients/c1/domains/example.com/"
	arc := gz(t, mkTar(t,
		pleskArc(t, sub+"backup_user-data_"+pleskTS+".tzst", file("httpdocs/index.html", "hi")),
		pleskArc(t, sub+"databases/shop_2/backup_sqldump_"+pleskTS+".tzst", file("shop.sql", "-- shop\n")),
		pleskArc(t, sub+"databases/stats_1/backup_sqldump_"+pleskTS+".tzst", file("stats.sql", "-- stats\n")),
		pleskArc(t, sub+"databases/stray/backup_sqldump_"+pleskTS+".tzst", file("stray.sql", "-- stray\n")),
		file(sub+"backup_info_"+pleskTS+".xml", xml),
		file("resellers/r1/backup_info_"+pleskTS+".xml.sig", "x"),
	))
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if g.Account != "exuser1" || !has(g.Warnings, `"Ex-User.1"`, "called exuser1") || g.Domains[0].DocrootRel != "httpdocs" {
		t.Fatalf("account: %+v", g)
	}
	byName := map[string]Database{}
	for _, d := range g.Databases {
		byName[d.Name] = d
	}
	if byName["shop"].Dump != "plesk/0.sql" || byName["shop"].Users[0].PasswordHash != mysqlHash || byName["stats"].Engine != "postgresql" || byName["stats"].Dump != "plesk/1.sql" || len(byName) != 2 {
		t.Fatalf("databases: %+v", g.Databases)
	}
	// A sealed PostgreSQL password gives no hash and, unlike a sealed MySQL
	// one, no hold: the planner reports the user it leaves out.
	if len(g.Holds) != 1 || !has(g.Holds, `databases/"stray"`, "belongs to no database") || byName["stats"].Users[0].PasswordHash != "" {
		t.Fatalf("holds: %q", g.Holds)
	}
	if !has(g.Warnings, "no usable password in the backup for the account") || !has(g.Warnings, `"resellers/r1/backup_info_`+pleskTS+`.xml.sig"`, "not read") {
		t.Fatalf("warnings: %q", g.Warnings)
	}
	d := readTree(t, dumps)
	if d["plesk/0.sql"] != "-- shop\n" || d["plesk/1.sql"] != "-- stats\n" || len(d) != 2 {
		t.Fatalf("dumps: %v", d)
	}
	if readTree(t, home)["httpdocs/index.html"] != "hi" {
		t.Fatal("web space not restored")
	}
	r := dryRun(t, res)
	if r.ReadyToExecute || !has(r.Holds, "stray") || !has(r.Holds, `PostgreSQL database grant`, `database "stats", user "statsuser"`) || !has(r.Holds, `database "shop", user "shopuser"@"localhost"`, "start with exuser1_") {
		t.Fatalf("plan: holds %q warnings %q", r.Holds, r.Warnings)
	}
}

func TestPleskRefusals(t *testing.T) {
	info := func(xml string) ent { return file("backup_info_"+pleskTS+".xml", xml) }
	data := pleskArc(t, "backup_user-data_"+pleskTS+".tzst", file("httpdocs/i.html", "x"))
	one := `<domain name="example.com"><phosting><preferences><sysuser name="exuser"/></preferences></phosting></domain>`
	for name, c := range map[string]struct {
		arc  []byte
		want string
	}{
		"windows":           {mkTar(t, data, info(`<migration-dump dump-version="18.0.50"><dump-info><os-description type="windows"/></dump-info>`+one+`</migration-dump>`)), "Plesk for Windows"},
		"incremental file":  {mkTar(t, pleskArc(t, "backup_user-data_"+pleskTS+"_2412021200.tzst", file("x", "x"))), "incremental"},
		"incremental index": {mkTar(t, data, info(`<migration-dump dump-version="18.0.50"><dump-info><related-dumps><related-dump>backup_info_2411011200.xml</related-dump></related-dumps></dump-info>`+one+`</migration-dump>`)), "incremental"},
		"two subscriptions": {mkTar(t, data, info(`<migration-dump dump-version="18.0.50">`+one+strings.Replace(one, "example.com", "example.net", 1)+`</migration-dump>`)), "2 subscriptions"},
		"two folders": {mkTar(t,
			pleskArc(t, "domains/a.example/backup_user-data_"+pleskTS+".tzst", file("x", "x")),
			pleskArc(t, "domains/b.example/backup_user-data_"+pleskTS+".tzst", file("x", "x"))), "more than one subscription"},
		"description elsewhere": {mkTar(t, data, file("domains/example.com/backup_info_"+pleskTS+".xml", `<migration-dump dump-version="18.0.50">`+one+`</migration-dump>`)), "different folders"},
		"old plesk":             {mkTar(t, data, info(`<migration-dump dump-version="12.5.30">`+one+`</migration-dump>`)), "Plesk 17"},
		"no subscription":       {mkTar(t, data, info(`<migration-dump dump-version="18.0.50"></migration-dump>`)), "no subscription"},
		"bad domain":            {mkTar(t, data, info(`<migration-dump dump-version="18.0.50"><domain name="-bad-"/></migration-dump>`)), "not a valid domain"},
		"dump of two files":     {mkTar(t, pleskArc(t, "databases/db_1/backup_sqldump_"+pleskTS+".tzst", file("a.sql", "a"), file("b.sql", "b"))), "more than one file"},
		"dump with a link":      {mkTar(t, pleskArc(t, "databases/db_1/backup_sqldump_"+pleskTS+".tzst", link("a.sql", "/etc/passwd"))), "only the dump"},
		"empty dump":            {mkTar(t, pleskArc(t, "databases/db_1/backup_sqldump_"+pleskTS+".tzst", dir("x/"))), "no database dump"},
	} {
		err := readErr(t, c.arc, ReadOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Content of an unknown kind holds the account.
	arc := mkTar(t, data, pleskArc(t, "backup_extension_"+pleskTS+".tzst", file("x", "x")),
		info(`<migration-dump dump-version="18.0.50">`+one+`</migration-dump>`))
	if res := inspect(t, arc, ProductAuto); !has(res.Bundle.Holds, "of the kind extension") {
		t.Fatalf("holds: %q", res.Bundle.Holds)
	}
	// A backup made without its content holds the account; a disabled
	// subscription is restored suspended.
	arc = mkTar(t, data, info(`<migration-dump dump-version="18.0.50 &lt;b&gt;" content-included="false">`+
		strings.Replace(one, `<phosting>`, `<properties><status><disabled-by name="admin"/></status></properties><phosting>`, 1)+`</migration-dump>`))
	if res := inspect(t, arc, ProductAuto); !has(res.Bundle.Holds, "without its content") || !res.Bundle.Suspended || res.Bundle.SourceVersion != "" {
		t.Fatalf("content-less: %+v", res.Bundle)
	}
}

// Plesk mail in an inspection is counted under a stand-in domain until the
// description names it; mail of a site left out is not counted.
func TestPleskMailStandIns(t *testing.T) {
	var m mailTracker
	for _, p := range []string{"mail/mail0" + standInSuffix + "/info/cur/a", "mail/mail1" + standInSuffix + "/x/cur/b", "mail/mail1" + standInSuffix + "/x/courierimapuiddb", "mail/example.org/y/cur/c"} {
		m.see(p, true)
	}
	m.renameDomains(map[string]string{"mail0" + standInSuffix: "example.com"}, standInSuffix)
	s := m.summary()
	if s.Mailboxes != 2 || s.Messages != 2 || len(s.CourierUIDs) != 0 || !m.boxes["example.com/info"] || !m.boxes["example.org/y"] {
		t.Fatalf("summary %+v boxes %v", s, m.boxes)
	}
}

func TestPleskZoneText(t *testing.T) {
	var z pleskZone
	if err := xml.Unmarshal([]byte(`<dns-zone type="master"><status><enabled/></status>
<dnsrec type="NS" src="example.com." dst="ns1.example.com."/>
<dnsrec type="TXT" src="_dmarc.example.com." dst="v=DMARC1; p=none &quot;q&quot; \ `+strings.Repeat("x", 300)+`"/>
<dnsrec type="A" src="*.example.com." dst="192.0.2.1"/>
<dnsrec type="A" src="a b.example.com." dst="192.0.2.1"/>
<dnsrec type="CNAME" src="c.example.com." dst="x;rm -rf"/>
<dnsrec type="MX" src="example.com." dst="mail.example.com." opt="high"/>
<dnsrec type="AAAA" src="v6.example.com." dst="192.0.2.1"/>
<dnsrec type="A&#x202E;&#x85;X" src="example.com." dst="192.0.2.1"/>
</dns-zone>`), &z); err != nil {
		t.Fatal(err)
	}
	b := &Bundle{}
	text, ok := pleskZoneText(b, "example.com", &z)
	if !ok || !strings.Contains(text, "@\tIN\tNS\tns1.example.com.\n") || !strings.Contains(text, "*\tIN\tA\t192.0.2.1\n") || !strings.Contains(text, "$TTL 86400\n") {
		t.Fatalf("zone:\n%s", text)
	}
	if !strings.Contains(text, "_dmarc\tIN\tTXT\t\"v=DMARC1; p=none \\\"q\\\" \\\\ x") || !strings.Contains(text, `xxx" "xxx`) {
		t.Fatalf("TXT not quoted and split:\n%s", text)
	}
	for _, bad := range []string{"a b", "rm -rf", "high", "v6"} {
		if strings.Contains(text, bad) {
			t.Fatalf("zone kept %q:\n%s", bad, text)
		}
	}
	if !has(b.Warnings, "names outside the zone or not valid", "unreadable AAAA records", "unreadable CNAME records", "unreadable MX records", "unknown records") {
		t.Fatalf("warnings: %q", b.Warnings)
	}
	if _, ok := pleskZoneText(b, "example.com", &pleskZone{Type: "slave"}); ok {
		t.Fatal("a secondary zone was carried over")
	}
}

// Text from a backup in a warning or hold cannot garble a terminal or flood
// a report.
func TestNotesAreClean(t *testing.T) {
	b := &Bundle{}
	b.warn("skipped %q and %s", "a\x1b[31mb", "c\u202ed\u0085e\nf\x00")
	b.hold("%s", strings.Repeat("é", 400))
	if w := b.Warnings[0]; strings.ContainsAny(w, "\x1b\u202e\u0085\n\x00") || !strings.Contains(w, `"a\x1b[31mb" and c d e f`) {
		t.Fatalf("warning: %q", w)
	}
	if h := b.Holds[0]; len(h) > 503 || !strings.HasSuffix(h, "...") || !utf8.ValidString(h) {
		t.Fatalf("hold: %d bytes, %q", len(h), h)
	}
	// The notes an CocoPanel backup carries in account.json are cleaned
	// the same way.
	holds := make([]string, 150)
	for i := range holds {
		holds[i] = "held\x1b[2J"
	}
	acct, _ := json.Marshal(map[string]any{"format_version": 1, "account": "eve", "primary_domain": "example.com",
		"domains":  []map[string]string{{"name": "example.com", "kind": "main", "docroot_rel": "public_html"}},
		"warnings": []string{"carried note\u202e"}, "holds": holds, "source_version": "1\n2"})
	g := inspect(t, mkTar(t, file("eve/account.json", string(acct))), ProductAuto).Bundle
	if len(g.Holds) != 100 || strings.Contains(g.Holds[0], "\x1b") || !has(g.Warnings, "carried note ") || has(g.Warnings, "\u202e") || g.SourceVersion != "1 2" {
		t.Fatalf("native notes: %q %q %q", g.Holds[:2], g.Warnings, g.SourceVersion)
	}
}

// ---------- aaPanel ----------

func aaSiteTar(t *testing.T, entries ...ent) string { return string(gz(t, mkTar(t, entries...))) }

func TestAAPanelSiteAndDatabases(t *testing.T) {
	site := aaSiteTar(t,
		dir("shop.example.com/"),
		file("shop.example.com/index.php", "<?php echo 'aa';"),
		file("shop.example.com/.user.ini", "open_basedir=/www/wwwroot/shop.example.com/:/tmp/\n"),
		file("shop.example.com/wp-content/uploads/a.txt", "a"),
	)
	arc := mkTar(t,
		dir("backups/"),
		file("backups/.DS_Store", "x"),
		file("backups/db_shop_wp_20241201_120001.sql.gz", string(gz(t, []byte("-- wp\n")))),
		file("backups/web_shop.example.com_20241201_120000_a1B2c3.tar.gz", site),
		file("backups/shop_logs_2024-12-01_12-00-02_mysql_data.sql.gz", string(gz(t, []byte("-- logs\n")))),
	)
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if res.Product != ProductAAPanel || g.Account != "shop" || g.PrimaryDomain != "shop.example.com" || g.PasswordHash != "" || len(g.Domains) != 1 || g.Domains[0].DocrootRel != "public_html" {
		t.Fatalf("bundle: %+v", g)
	}
	if len(g.Databases) != 2 || g.Databases[0].Dump == "" || g.Databases[1].Dump == "" || len(g.Databases[0].Users) != 0 {
		t.Fatalf("databases: %+v", g.Databases)
	}
	for _, w := range [][]string{{"called shop after the site shop.example.com"}, {"open_basedir", "/home/shop/public_html/"}, {"do not hold mail"}, {"shop_wp has a dump but no database user"}} {
		if !has(g.Warnings, w...) {
			t.Fatalf("no warning with %q in %q", w, g.Warnings)
		}
	}
	files := readTree(t, home)
	if files["public_html/index.php"] != "<?php echo 'aa';" || files["public_html/wp-content/uploads/a.txt"] != "a" || files["public_html/.user.ini"] == "" || len(files) != 3 {
		t.Fatalf("files: %v", files)
	}
	if d := readTree(t, dumps); d["mysql/shop_wp.sql"] != "-- wp\n" || d["mysql/shop_logs.sql"] != "-- logs\n" {
		t.Fatalf("dumps: %v", d)
	}
	// The planner gets both databases; without users they are not created,
	// which the report says.
	r := dryRun(t, res)
	if !r.ReadyToExecute || r.Account != "shop" || !has(r.Warnings, "database shop_wp has no database user") || !has(r.Warnings, "no usable password for the account shop") {
		t.Fatalf("plan: ready=%v holds %q warnings %q", r.ReadyToExecute, r.Holds, r.Warnings)
	}
	// A database named without the account's prefix holds the plan.
	arc = mkTar(t, file("web_shop.example.com_20241201_120000.tar.gz", site), file("db_wordpress_20241201_120001.sql.gz", string(gz(t, []byte("x")))))
	if r := dryRun(t, inspect(t, arc, ProductAuto)); r.ReadyToExecute || !has(r.Holds, `Database "wordpress" does not start with shop_`) {
		t.Fatalf("holds: %q", r.Holds)
	}
}

// A site backup packed as ./... or as loose files keeps its paths; one
// with a top folder loses it.
func TestAAPanelSiteLayouts(t *testing.T) {
	for name, site := range map[string]string{
		"dot":   aaSiteTar(t, dir("./"), file("./index.html", "x"), file("./css/a.css", "y")),
		"loose": aaSiteTar(t, file("index.html", "x"), file("css/a.css", "y")),
		"top":   aaSiteTar(t, file("example.com/index.html", "x"), file("example.com/css/a.css", "y")),
	} {
		res, home, _ := readInto(t, mkTar(t, file("web_example.com_20241201_120000.tar.gz", site)), ProductAuto)
		if files := readTree(t, home); files["public_html/index.html"] != "x" || files["public_html/css/a.css"] != "y" || res.Bundle.Account != "example" {
			t.Fatalf("%s: %v", name, files)
		}
	}
	outside := aaSiteTar(t, file("example.com/index.html", "x"), file("other/a.css", "y"))
	if err := readErr(t, mkTar(t, file("web_example.com_20241201_120000.tar.gz", outside)), ReadOptions{}); err == nil || !strings.Contains(err.Error(), "outside its folder") {
		t.Fatalf("outside: %v", err)
	}
}

func TestAAPanelRefusals(t *testing.T) {
	site := file("web_example.com_20241201_120000.tar.gz", aaSiteTar(t, file("example.com/i.html", "x")))
	for name, c := range map[string]struct {
		arc  []byte
		want string
	}{
		"two sites":   {mkTar(t, site, file("web_example.net_20241201_120000.tar.gz", aaSiteTar(t, file("example.net/i.html", "x")))), "more than one aaPanel site"},
		"no site":     {mkTar(t, file("db_example_20241201_120000.sql.gz", string(gz(t, []byte("x"))))), "no site backup"},
		"not domain":  {mkTar(t, file("web_mysite_20241201_120000.tar.gz", aaSiteTar(t, file("mysite/i.html", "x")))), "not named after a domain"},
		"zip":         {append([]byte("PK\x03\x04"), make([]byte, 600)...), "ZIP archives"},
		"traversal":   {mkTar(t, file("web_example.com_20241201_120000.tar.gz", aaSiteTar(t, file("../../etc/x", "x")))), "escapes"},
		"file beside": {mkTar(t, file("web_example.com_20241201_120000.tar.gz", aaSiteTar(t, file("example.com/i.html", "x"), file("other.html", "y")))), "outside its folder"},
	} {
		err := readErr(t, c.arc, ReadOptions{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Files that are no aaPanel backup hold the account; a database name
	// CocoPanel cannot use is left out with a hold.
	arc := mkTar(t, site, file("web_example.com_20241201_120000.zip", "PK"), file("notes.txt", "x"),
		file("db_my-db_20241201_120000.sql.gz", string(gz(t, []byte("x")))))
	res := inspect(t, arc, ProductAuto)
	if !has(res.Bundle.Holds, "ZIP backup") || !has(res.Bundle.Holds, `"notes.txt"`, "neither") || !has(res.Bundle.Holds, "db_my-db", "left out") || len(res.Bundle.Databases) != 0 {
		t.Fatalf("holds: %q", res.Bundle.Holds)
	}
	// aaPanel does not say how it names PostgreSQL backups; a PostgreSQL
	// dump under a MySQL backup's name is not taken for MySQL.
	pg := gz(t, []byte("--\n-- PostgreSQL database dump\n--\n\nSET statement_timeout = 0;\n"))
	res, _, dumps := readInto(t, mkTar(t, site, file("db_example_pg_20241201_120000.sql.gz", string(pg))), ProductAuto)
	if !has(res.Bundle.Holds, `"db_example_pg_20241201_120000.sql.gz" is a PostgreSQL dump`) || len(res.Bundle.Databases) != 0 || len(readTree(t, dumps)) != 0 {
		t.Fatalf("holds %q databases %+v dumps %v", res.Bundle.Holds, res.Bundle.Databases, readTree(t, dumps))
	}
}

// ---------- CWP ----------

const cwpMailbox = "INSERT INTO `mailbox` (`username`,`password`,`name`,`maildir`,`quota`,`local_part`,`domain`,`created`,`modified`,`active`) VALUES " +
	"('info@example.com','{SHA512-CRYPT}" + sha512Hash + "','Info','example.com/info/',104857600,'info','example.com','2024-01-01 00:00:00','2024-01-01 00:00:00',1)," +
	"('old@example.com','{MD5-CRYPT}$1$abcdefgh$0123456789abcdefghijkl','Old','example.com/old/',0,'old','example.com',NOW(),NOW(),0)," +
	"('plain@example.com','{PLAIN}mail-secret-2','','example.com/plain/',0,'plain','example.com',NOW(),NOW(),1)," +
	"('x@other.org','{SHA512-CRYPT}" + sha512Hash + "','','other.org/x/',0,'x','other.org',NOW(),NOW(),1)," +
	"('odd@example.com','{SHA512-CRYPT}" + sha512Hash + "','','elsewhere/odd/',0,'odd','example.com',NOW(),NOW(),1);\n"

const cwpAlias = "-- MySQL dump\n/*!40101 SET NAMES utf8 */;\nDROP TABLE IF EXISTS `alias`;\n" +
	"CREATE TABLE `alias` (\n  `address` varchar(255) NOT NULL,\n  `goto` text NOT NULL,\n  `domain` varchar(255) NOT NULL,\n" +
	"  `created` datetime NOT NULL DEFAULT '2000-01-01 00:00:00',\n  `modified` datetime NOT NULL,\n  `active` tinyint(1) NOT NULL DEFAULT '1',\n" +
	"  PRIMARY KEY (`address`),\n  KEY `domain` (`domain`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8;\n" +
	"INSERT INTO `alias` VALUES ('info@example.com','info@example.com','example.com',NOW(),NOW(),1)," +
	"('sales@example.com','info@example.com, boss@example.net','example.com',NOW(),NOW(),1)," +
	"('@example.com','info@example.com','example.com',NOW(),NOW(),1)," +
	"('away@example.com','away@example.com,away#example.com@autoreply.example.com','example.com',NOW(),NOW(),1)," +
	"('gone@example.com','x@example.net','example.com',NOW(),NOW(),0);\n"

func cwpGrantsText() string {
	return "GRANT USAGE ON *.* TO `bob_u`@`localhost` IDENTIFIED BY PASSWORD '" + mysqlHash + "';\n" +
		"GRANT ALL PRIVILEGES ON `bob\\_wp`.* TO `bob_u`@`localhost`;\n" +
		"GRANT ALL PRIVILEGES ON `bob\\_%`.* TO `bob_u`@`localhost`;\n" +
		"GRANT USAGE ON *.* TO `bob_ro`@`localhost`;\nGRANT SELECT ON `bob\\_shop`.* TO `bob_ro`@`localhost`;\n"
}

// cwpBackup is a Backup Manager backup, <user>.tar.gz, with the folders
// several panels share before the files that name CWP.
func cwpBackup(t *testing.T) []byte {
	cert, key := testCert(t, "example.com")
	return gz(t, mkTar(t,
		file("mysql/bob_wp.sql.gz", string(gz(t, []byte("-- wp\n")))),
		file("mysql/bob_shop.sql", "-- shop\n"),
		file("mysql/bob_%.sql.gz", string(gz(t, nil))),
		file("mysql/user_grants.sql", cwpGrantsText()),
		file("mysql/dump.log", "done"),
		file("vmail/example.com/info/cur/1"+mdName, "cwp mail"),
		file("vmail/example.com/info/courierimapuiddb", "1 1\n"),
		file("vmail/example.com/old/cur/2"+mdName, "old mail"),
		file("vmail/example.com/stray/Maildir/new/3"+mdName, "stray mail"),
		dir("home/"),
		file("home/public_html/index.php", "<?php echo 'cwp';"),
		file("home/public_html/shop/index.php", "shop"),
		file("home/.conf/webservers/example.com.conf", `{"php-fpm_ver":"8.1","webserver":"nginx-php-fpm"}`),
		file("home/.conf/webservers/shop.example.net.conf", `{"php-fpm_ver":"7.4"}`),
		file("conf.json", `{"email":"bob@example.org","package_name":"default","package_id":"1","domain":"example.com","reseller":"0"}`),
		file("domains.json", `[{"domain":"shop.example.net","domain_path":"/home/bob/public_html/shop"}]`),
		file("subdomains.json", `{"1":{"subdomain":"blog","domain":"example.com","path":"/home/bob/public_html/blog"},"2":{"subdomain":"api","domain":"example.com","path":"/srv/api"}}`),
		file("contentBackup.json", `{"mysql":["bob\\_wp","bob\\_shop","bob\\_%"],"home":true}`),
		file("passwd", "bob:"+sha512Hash+":19000:0:99999:7:::\n"),
		file("postfix/mailbox.sql", cwpMailbox),
		file("postfix/alias.sql", cwpAlias),
		file("postfix/vacation.sql", "INSERT INTO vacation (email, subject, body) VALUES ('away@example.com','Away','Back soon');\n"),
		file("postfix/domain.sql", "INSERT INTO domain (domain) VALUES ('example.com');\n"),
		file("named/example.com.db", "$TTL 14400\n@ IN SOA ns1.example.com. root.example.com. 1 3600 600 604800 300\n@ IN A 192.0.2.20\n"),
		file("named/other.org.db", "$TTL 14400\n@ IN A 192.0.2.21\n"),
		file("ssl/autossl/cert/example.com.cert", cert),
		file("ssl/autossl/key/example.com.key", key),
		file("ssl/autossl/ssl.json", "{}"),
		file("cron/bob", "* * * * * true\n"),
	))
}

func TestCWPBackup(t *testing.T) {
	arc := cwpBackup(t)
	res, home, dumps := readInto(t, arc, ProductAuto)
	g := res.Bundle
	if res.Product != ProductCWP || g.Account != "bob" || g.PasswordHash != sha512Hash || g.Plan != "default" || g.ContactEmail != "bob@example.org" || g.PHPVersion != "8.1" {
		t.Fatalf("account: %+v", g)
	}
	if !reflect.DeepEqual(names(g.Domains), []string{"addon:shop.example.net", "main:example.com", "subdomain:api.example.com", "subdomain:blog.example.com"}) {
		t.Fatalf("domains: %v", names(g.Domains))
	}
	for _, d := range g.Domains {
		want := map[string]string{"example.com": "public_html 8.1", "shop.example.net": "public_html/shop 7.4", "blog.example.com": "public_html/blog ", "api.example.com": "public_html/api.example.com "}[d.Name]
		if got := d.DocrootRel + " " + d.PHPVersion; got != want {
			t.Fatalf("%s: %q, want %q", d.Name, got, want)
		}
	}
	dbs := map[string]Database{}
	for _, d := range g.Databases {
		dbs[d.Name] = d
	}
	if len(dbs) != 2 || dbs["bob_wp"].Dump != "mysql/bob_wp.sql" || dbs["bob_shop"].Dump != "mysql/bob_shop.sql" ||
		!reflect.DeepEqual(dbs["bob_wp"].Users, []DBUser{{Name: "bob_u", Host: "localhost", PasswordHash: mysqlHash}}) ||
		!reflect.DeepEqual(dbs["bob_shop"].Users, []DBUser{{Name: "bob_ro", Host: "localhost"}}) {
		t.Fatalf("databases: %+v", g.Databases)
	}
	if d := readTree(t, dumps); d["mysql/bob_wp.sql"] != "-- wp\n" || d["mysql/bob_shop.sql"] != "-- shop\n" || len(d) != 2 {
		t.Fatalf("dumps: %v", d)
	}
	if len(g.Mailboxes) != 2 || g.Mailboxes[0].Address != "info@example.com" || g.Mailboxes[0].PasswordHash != sha512Hash || g.Mailboxes[0].QuotaMiB != 100 ||
		g.Mailboxes[1].Address != "plain@example.com" || !sha512Of(g.Mailboxes[1].PasswordHash, "mail-secret-2") {
		t.Fatalf("mailboxes: %+v", g.Mailboxes)
	}
	fwd := map[string][]string{}
	for _, f := range g.Forwarders {
		fwd[f.Source] = f.Destinations
	}
	if !reflect.DeepEqual(fwd, map[string][]string{"sales@example.com": {"info@example.com", "boss@example.net"}, "@example.com": {"info@example.com"}}) {
		t.Fatalf("forwarders: %v", fwd)
	}
	if len(g.DNSZones) != 1 || g.DNSZones[0].Domain != "example.com" || len(g.TLS) != 1 || g.TLS[0].Domain != "example.com" {
		t.Fatalf("dns %+v tls %d", g.DNSZones, len(g.TLS))
	}
	for _, w := range [][]string{
		{"bob_%", "patterns"}, {"bob_ro", "no password hash"}, {"gone@example.com", "turned off"}, {"autoresponders"},
		{"stray@example.com", "no mail account"}, {"named/other.org.db", "none of the account's domains"},
		{"api.example.com", "public_html/api.example.com"}, {"cron jobs and FTP accounts"}, {"courierimapuiddb", "info@example.com"},
		{`"cron/bob"`, "not read"}, {"name pattern", "bob_%"},
	} {
		if !has(g.Warnings, w...) {
			t.Fatalf("no warning with %q in %q", w, g.Warnings)
		}
	}
	if has(g.Warnings, "old@example.com") || has(g.Warnings, "positional") {
		t.Fatalf("unexpected warnings: %q", g.Warnings)
	}
	if len(g.Holds) != 3 || !has(g.Holds, "old@example.com", "turned off") || !has(g.Holds, "x@other.org", "not one of the account's domains") || !has(g.Holds, "odd@example.com", `"elsewhere/odd/"`) {
		t.Fatalf("holds: %q", g.Holds)
	}
	files := readTree(t, home)
	for p, w := range map[string]string{
		"public_html/index.php": "<?php echo 'cwp';", "public_html/shop/index.php": "shop",
		"mail/example.com/info/cur/1" + mdName: "cwp mail", "mail/example.com/stray/new/3" + mdName: "stray mail",
		".conf/webservers/example.com.conf": `{"php-fpm_ver":"8.1","webserver":"nginx-php-fpm"}`,
	} {
		if files[p] != w {
			t.Fatalf("%s = %q (files %v)", p, files[p], files)
		}
	}
	noSecrets(t, res, "mail-secret-2")

	r := dryRun(t, res)
	if r.ReadyToExecute || r.Account != "bob" || r.MailboxesPreserved != 2 || r.ForwardersCount != 2 || r.TLSCertsCount != 1 || len(r.DNSZones) != 1 {
		t.Fatalf("plan: %+v", r)
	}
	if !has(r.Holds, "old@example.com") || !has(r.Warnings, "gone@example.com") {
		t.Fatalf("reader notes did not reach the plan: %q %q", r.Holds, r.Warnings)
	}
	ins := inspect(t, arc, ProductAuto)
	if !reflect.DeepEqual(ins.Bundle.Warnings, g.Warnings) || !reflect.DeepEqual(ins.Bundle.Holds, g.Holds) || !reflect.DeepEqual(ins.Mail, res.Mail) {
		t.Fatalf("inspection differs: %q", ins.Bundle.Warnings)
	}
}

// An INSERT without column names is read in PostfixAdmin's order; a record
// that does not agree with itself is not guessed at.
func TestCWPPositionalMail(t *testing.T) {
	arc := mkTar(t,
		file("conf.json", `{"domain":"example.com"}`),
		file("contentBackup.json", `{"mysql":{"0":"bob_wp"}}`),
		file("mysql/bob_wp.sql", "-- wp\n"),
		file("home/public_html/i.html", "x"),
		file("postfix/mailbox.sql", "INSERT INTO mailbox VALUES ('info@example.com','{SHA512-CRYPT}"+sha512Hash+"','Info','example.com/info/',0,'info','example.com',NOW(),NOW(),1),"+
			"('info2@example.com','example.com/info2/','{SHA512-CRYPT}"+sha512Hash+"','Info',0,'info2','example.com',NOW(),NOW(),1);"),
		file("postfix/alias.sql", "INSERT INTO alias VALUES ('fw@example.com','a@example.net','example.com',NOW(),NOW(),1);"),
	)
	res := inspect(t, arc, ProductAuto)
	g := res.Bundle
	if g.Account != "bob" || !has(g.Warnings, "called bob after the prefix of the database names") {
		t.Fatalf("account: %s %q", g.Account, g.Warnings)
	}
	if len(g.Mailboxes) != 1 || g.Mailboxes[0].Address != "info@example.com" || len(g.Forwarders) != 1 {
		t.Fatalf("mail: %+v %+v", g.Mailboxes, g.Forwarders)
	}
	if !has(g.Warnings, "postfix/alias.sql, postfix/mailbox.sql names no table columns") || !has(g.Holds, "1 mail account or forwarder record(s)") {
		t.Fatalf("warnings %q holds %q", g.Warnings, g.Holds)
	}
	// Without a user in the paths or a shared prefix, the domain names the
	// account.
	arc = mkTar(t, file("conf.json", `{"domain":"www.my-shop.example"}`), file("home/i.html", "x"))
	if g := inspect(t, arc, ProductAuto).Bundle; g.Account != "myshop" || !has(g.Warnings, "called myshop after www.my-shop.example") {
		t.Fatalf("account: %s %q", g.Account, g.Warnings)
	}
}

// A CWP-to-CWP move archive names the user in its folder and keeps the
// website files elsewhere.
func TestCWPMoveArchive(t *testing.T) {
	arc := gz(t, mkTar(t,
		dir("cwpmove-carol/"),
		file("cwpmove-carol/conf.json", `{"domain":"example.com","email":"not an address"}`),
		file("cwpmove-carol/package.json", `{"name":"default"}`),
		file("cwpmove-carol/mysql/dump.log", "x"),
		file("cwpmove-carol/ftp/accounts_ftp.json", "[]"),
		file("cwpmove-carol/named/example.com.db", "$TTL 300\n@ IN A 192.0.2.5\n"),
	))
	g := inspect(t, arc, ProductAuto).Bundle
	if g.Account != "carol" || g.ContactEmail != "" || len(g.DNSZones) != 1 || !has(g.Holds, "no website files") || !has(g.Warnings, `"ftp/accounts_ftp.json"`, "not read") {
		t.Fatalf("bundle: %+v", g)
	}
	for name, c := range map[string]struct {
		arc  []byte
		want string
	}{
		"no conf":      {mkTar(t, file("domains.json", "[]")), "no conf.json"},
		"bad conf":     {mkTar(t, file("conf.json", `["x"]`)), "not a JSON object"},
		"bad domain":   {mkTar(t, file("conf.json", `{"domain":"../x"}`)), "not a valid domain"},
		"two dumps":    {mkTar(t, file("mysql/bob_wp.sql", "a"), file("mysql/bob_wp.sql.gz", string(gz(t, []byte("b")))), file("conf.json", `{"domain":"example.com"}`)), "more than one dump"},
		"mixed panels": {mkTar(t, file("mysql/bob_wp.sql", "a"), file("meta.xml", "<metaFile/>")), "mixes the layouts"},
	} {
		if err := readErr(t, c.arc, ReadOptions{}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Lists CWP writes in other shapes, or cannot be read.
	arc = mkTar(t,
		file("conf.json", `{"domain":"example.com"}`),
		file("domains.json", `{"domain":"one.example.net","domain_path":"/home/dave/one"}`),
		file("subdomains.json", `[1,2]`),
		file("contentBackup.json", `{"mysql":"dave_x"}`),
		file("postfix/mailbox.sql", "INSERT INTO mailbox VALUES ('unterminated"),
		file("home/i.html", "x"),
	)
	g = inspect(t, arc, ProductAuto).Bundle
	if g.Account != "dave" || !reflect.DeepEqual(names(g.Domains), []string{"addon:one.example.net", "main:example.com"}) || len(g.Databases) != 1 {
		t.Fatalf("bundle: %+v", g)
	}
	if !has(g.Holds, "subdomains.json", "could not be read") || !has(g.Holds, "postfix/mailbox.sql", "byte 28") || has(g.Holds, "unterminated") {
		t.Fatalf("holds: %q", g.Holds)
	}
}

// ---------- SQL ----------

func TestSQLInserts(t *testing.T) {
	text := "-- comment\n# another\n/* block; 'quote */\n/*!40101 SET NAMES utf8mb4 */;\n" +
		"CREATE TABLE IF NOT EXISTS `db`.`t` (`a` int, b varchar(10) DEFAULT 'x,y', `c` decimal(10,2), PRIMARY KEY (`a`), UNIQUE KEY u (b));\n" +
		"INSERT IGNORE INTO `db`.`t` VALUES (1,'it\\'s','a''b'),(-2,_utf8mb4'x\\_y',X'414243'),(NULL,N'n',NOW()) ON DUPLICATE KEY UPDATE a=VALUES(a);\n" +
		"insert into u (p, q) value (TRUE, \"dq\\n\"), (0x1F, 'tab\\there' 'joined');\n" +
		"REPLACE INTO v SET a=1;\n" +
		"UPDATE t SET a=1 WHERE b=';';\n"
	tables, err := sqlInserts(text)
	if err == nil {
		t.Fatalf("REPLACE ... SET is not a VALUES list: %+v", tables)
	}
	text = strings.Replace(text, "REPLACE INTO v SET a=1;\n", "", 1)
	tables, err = sqlInserts(text)
	if err != nil {
		t.Fatal(err)
	}
	if len(tables) != 2 || tables[0].name != "t" || !reflect.DeepEqual(tables[0].cols, []string{"a", "b", "c"}) || tables[1].name != "u" || !reflect.DeepEqual(tables[1].cols, []string{"p", "q"}) {
		t.Fatalf("tables: %+v", tables)
	}
	got := func(row []sqlValue) []string {
		var out []string
		for _, v := range row {
			if v.expr {
				out = append(out, "<expr>")
			} else {
				out = append(out, v.text)
			}
		}
		return out
	}
	want := [][]string{{"1", "it's", "a'b"}, {"-2", `x\_y`, "ABC"}, {"", "n", "<expr>"}, {"1", "dq\n"}, {"0x1F", "tab\therejoined"}}
	var rows [][]string
	for _, tb := range tables {
		for _, r := range tb.rows {
			rows = append(rows, got(r))
		}
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("rows:\n%q\nwant\n%q", rows, want)
	}

	for name, bad := range map[string]string{
		"string":  "INSERT INTO t VALUES ('secret-value",
		"comment": "/* never ends",
		"junk":    "INSERT INTO t VALUES (1) garbage;",
		"no list": "INSERT INTO t (a, VALUES (1);",
		"call":    "INSERT INTO t VALUES (f(1;",
	} {
		_, err := sqlInserts(bad)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	many := "INSERT INTO t VALUES " + strings.Repeat("(1),", maxSQLRows) + "(1);"
	if _, err := sqlInserts(many); err == nil || !strings.Contains(err.Error(), "more rows") {
		t.Fatalf("row cap: %v", err)
	}
	wide := "INSERT INTO t VALUES (" + strings.Repeat("1,", maxSQLItems) + "1);"
	if _, err := sqlInserts(wide); err == nil || !strings.Contains(err.Error(), "more values") {
		t.Fatalf("item cap: %v", err)
	}
}

// ---------- detection and hostile archives ----------

// Members of folders several panels share are read before the format is
// known, wherever they are in the archive.
func TestSharedFoldersBeforeTheFormat(t *testing.T) {
	cpanel := gz(t, mkTar(t,
		file("cpmove-bob/mysql/bob_wp.sql", "-- early\n"),
		file("cpmove-bob/cp/bob", "DNS=example.com\n"),
		file("cpmove-bob/mysql.sql", "GRANT USAGE ON *.* TO 'bob_u'@'localhost' IDENTIFIED BY PASSWORD '"+mysqlHash+"';\nGRANT ALL PRIVILEGES ON `bob\\_wp`.* TO 'bob_u'@'localhost';\n"),
	))
	res, _, dumps := readInto(t, cpanel, ProductAuto)
	if res.Product != ProductCPanel || len(res.Bundle.Databases) != 1 || res.Bundle.Databases[0].Dump != "mysql/bob_wp.sql" || readTree(t, dumps)["mysql/bob_wp.sql"] != "-- early\n" {
		t.Fatalf("cpanel: %s %+v", res.Product, res.Bundle.Databases)
	}
	// CyberPanel's vmail/<user>/Maildir/ names the format; its domain comes
	// with meta.xml.
	cyber := mkTar(t,
		file("backup-example.com/vmail/info/Maildir/cur/1"+mdName, "early mail"),
		file("backup-example.com/meta.xml", `<metaFile><masterDomain>example.com</masterDomain><externalApp>examp1234</externalApp></metaFile>`),
	)
	res, home, _ := readInto(t, cyber, ProductAuto)
	if got := readTree(t, home); res.Product != ProductCyberPanel || !reflect.DeepEqual(got, map[string]string{"mail/example.com/info/cur/1" + mdName: "early mail"}) {
		t.Fatalf("cyberpanel: %s %v", res.Product, got)
	}
	// A shared folder at another depth than the file that names the format
	// mixes layouts.
	mixed := mkTar(t, file("home/x", "x"), file("alice/account.json", `{"format_version":1}`))
	if err := readErr(t, mixed, ReadOptions{}); err == nil || !strings.Contains(err.Error(), "mixes") {
		t.Fatalf("mixed: %v", err)
	}
	// Naming the format reads a tar whose folder looks like another panel's.
	site := file("backup/web_example.com_20241201_120000.tar.gz", aaSiteTar(t, file("example.com/i.html", "x")))
	if err := readErr(t, mkTar(t, dir("backup/"), site), ReadOptions{}); err == nil {
		t.Fatal("a folder named backup/ should read as DirectAdmin and fail")
	}
	if err := readErr(t, mkTar(t, dir("backup/"), site), ReadOptions{Product: ProductAAPanel}); err != nil {
		t.Fatalf("named format: %v", err)
	}
	inHome := mkTar(t, dir("home/"), file("home/web_example.com_20241201_120000.tar.gz", aaSiteTar(t, file("example.com/i.html", "x"))))
	if err := readErr(t, inHome, ReadOptions{}); err == nil {
		t.Fatal("a site backup in a folder called home/ was taken for aaPanel's without naming the format")
	}
	if res, home, _ := readInto(t, inHome, ProductAAPanel); res.Bundle.PrimaryDomain != "example.com" || readTree(t, home)["public_html/i.html"] != "x" {
		t.Fatalf("named format in home/: %+v %v", res.Bundle, readTree(t, home))
	}
}

func TestHostileNewFormats(t *testing.T) {
	info := file("backup_info_"+pleskTS+".xml", `<migration-dump dump-version="18.0.50"><domain name="example.com"><phosting><preferences><sysuser name="exuser"/></preferences></phosting></domain></migration-dump>`)
	small := Limits{MaxEntries: 40, MaxFileBytes: 1 << 10, MaxTotalBytes: 64 << 10}
	// The dump itself is within the per-file limit; what it expands to is not.
	bombLim := Limits{MaxTotalBytes: 64 << 10}
	bomb := pleskArc(t, "databases/db_1/backup_sqldump_"+pleskTS+".tzst", file("db.sql", strings.Repeat("INSERT INTO t VALUES (1);\n", 40_000)))
	many := make([]ent, 60)
	for i := range many {
		many[i] = file("httpdocs/f"+strconv.Itoa(i), "x")
	}
	for name, c := range map[string]struct {
		arc  []byte
		opt  ReadOptions
		want string
	}{
		"traversal in web space":  {mkTar(t, pleskArc(t, "backup_user-data_"+pleskTS+".tzst", file("../../etc/cron.d/x", "x")), info), ReadOptions{}, ""},
		"absolute in web space":   {mkTar(t, pleskArc(t, "backup_user-data_"+pleskTS+".tzst", file("/etc/passwd", "x")), info), ReadOptions{}, ""},
		"traversal in mail":       {mkTar(t, pleskArc(t, "backup_domainmail_"+pleskTS+".tzst", file("info/Maildir/../../../x", "x")), info), ReadOptions{}, ""},
		"traversal in a dump":     {mkTar(t, pleskArc(t, "databases/db_1/backup_sqldump_"+pleskTS+".tzst", file("../db.sql", "x")), info), ReadOptions{}, ""},
		"oversize nested file":    {mkTar(t, pleskArc(t, "backup_user-data_"+pleskTS+".tzst", file("httpdocs/big", strings.Repeat("x", 2<<10))), info), ReadOptions{Limits: small}, "limit"},
		"entries across archives": {mkTar(t, pleskArc(t, "backup_user-data_"+pleskTS+".tzst", many...), info), ReadOptions{Limits: small}, "entries"},
		"dump bomb":               {mkTar(t, bomb, info), ReadOptions{Limits: bombLim}, "expand beyond"},
		"dump bomb inspected":     {mkTar(t, bomb, info), ReadOptions{Limits: bombLim}, "expand beyond"},
		"dump over file limit":    {mkTar(t, bomb, info), ReadOptions{Limits: small}, "per-file limit"},
		"openpgp":                 {append([]byte{0x85, 0x01, 0x0c, 0x03}, make([]byte, 600)...), ReadOptions{}, "OpenPGP"},
		"openpgp new format":      {append([]byte{0xc1, 0x8c, 0x03}, make([]byte, 600)...), ReadOptions{}, "OpenPGP"},
		"armored":                 {[]byte("-----BEGIN PGP MESSAGE-----\n\nhQEMA...\n"), ReadOptions{}, "OpenPGP"},
		"gpg of a gzip":           {append([]byte{0x8c, 0x0d, 0x04}, make([]byte, 600)...), ReadOptions{}, "OpenPGP"},
	} {
		var err error
		if name == "dump bomb inspected" {
			_, err = Read(bytes.NewReader(c.arc), c.opt)
		} else {
			err = readErr(t, c.arc, c.opt)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A tar whose first name byte looks like an OpenPGP packet is still a tar.
	native := mkTar(t, file("\xc3\xa9t\xc3\xa9/account.json", `{"format_version":1,"account":"eve","primary_domain":"example.com","domains":[{"name":"example.com","kind":"main","docroot_rel":"public_html"}]}`))
	if res := inspect(t, native, ProductAuto); res.Bundle.Account != "eve" {
		t.Fatalf("tar read as OpenPGP: %+v", res.Bundle)
	}
	// Links and devices in a Plesk web space or mail archive are not created.
	home := t.TempDir()
	sink, _ := NewSink(home, t.TempDir())
	arc := mkTar(t,
		pleskArc(t, "backup_user-data_"+pleskTS+".tzst", link("httpdocs/l", "/etc"), ent2("httpdocs/hard", tar.TypeLink, "httpdocs/x"), ent2("httpdocs/fifo", tar.TypeFifo, "")),
		pleskArc(t, "backup_domainmail_"+pleskTS+".tzst", link("info/Maildir/cur", "/var/mail")),
		info,
	)
	res, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink})
	sink.Close()
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped < 4 || len(readTree(t, home)) != 0 {
		t.Fatalf("skipped %d, files %v", res.Skipped, readTree(t, home))
	}
	for _, p := range []string{"httpdocs/l", "httpdocs/hard", "httpdocs/fifo", "mail/example.com/info/cur"} {
		if _, err := os.Lstat(filepath.Join(home, filepath.FromSlash(p))); err == nil {
			t.Fatalf("%s was created", p)
		}
	}
}

// A small member that expands far beyond the limits is stopped while it is
// read, even when nothing is written (an inspection).
func TestNestedBombStopsEvenWhenInspecting(t *testing.T) {
	zeros := zst(t, mkTar(t, file("./public_html/zeros", strings.Repeat("\x00", 4<<20))))
	if len(zeros) > 64<<10 {
		t.Fatalf("test archive did not compress: %d bytes", len(zeros))
	}
	arc := mkTar(t,
		file("pam/passwd", "carol:x:1003:1003::/home/carol:/bin/bash\n"),
		file("web/example.com/hestia/web.conf", "DOMAIN='example.com'\n"),
		file("web/example.com/domain_data.tar.zst", string(zeros)),
	)
	lim := Limits{MaxTotalBytes: 1 << 20}
	if _, err := Read(bytes.NewReader(arc), ReadOptions{Limits: lim}); err == nil || !strings.Contains(err.Error(), "expand beyond") {
		t.Fatalf("inspection: %v", err)
	}
	home, dumps := t.TempDir(), t.TempDir()
	sink, _ := NewSink(home, dumps)
	defer sink.Close()
	if _, err := Read(bytes.NewReader(arc), ReadOptions{Sink: sink, Limits: lim}); err == nil {
		t.Fatal("restore accepted a member larger than the total limit")
	}
	// A compressed dump is bounded the same way.
	dump := zst(t, []byte(strings.Repeat("INSERT INTO t VALUES (1);\n", 200_000)))
	arc = mkTar(t,
		file("pam/passwd", "carol:x:1003:1003::/home/carol:/bin/bash\n"),
		file("web/example.com/hestia/web.conf", "DOMAIN='example.com'\n"),
		file("db/carol_wp/carol_wp.mysql.sql.zst", string(dump)),
	)
	if _, err := Read(bytes.NewReader(arc), ReadOptions{Limits: lim}); err == nil || !strings.Contains(err.Error(), "expand beyond") {
		t.Fatalf("compressed dump: %v", err)
	}
}

// ---------- the planner ----------

// A Plesk subscription without anything to hold is ready to restore, with
// its own document root for the main domain and its aliases. A PostgreSQL
// user's plain password becomes a SCRAM-SHA-256 secret, and a stored MD5
// hash is kept with a warning.
func TestPleskCleanPlan(t *testing.T) {
	cert, key := testCert(t, "example.com")
	const pgMD5 = "md50123456789abcdef0123456789abcdef"
	xml := `<migration-dump dump-version="18.0.65" content-included="true"><dump-info><os-description type="unix"/></dump-info>
<domain name="example.com"><preferences><domain-alias name="example.org" mail="false" web="true"><status><enabled/></status></domain-alias></preferences>
<properties><status><enabled/></status><dns-zone type="master"><status><enabled/></status><dnsrec type="A" src="example.com." dst="192.0.2.10"/></dns-zone></properties>
<mailsystem><properties><status><enabled/></status></properties><mailusers><mailuser name="info" forwarding-enabled="false"><properties><password type="plain">mail-secret-3</password></properties><preferences><mailbox enabled="true" type="mdir"/></preferences></mailuser></mailusers></mailsystem>
<databases><database name="exuser_wp" type="mysql"><dbuser name="exuser_wpu"><password type="plain">db-secret-3</password></dbuser></database>
<database name="exuser_stats" type="postgresql"><dbuser name="exuser_statsu"><password type="plain" encoding="base64">` + b64("pg-secret-3") + `</password><accesshost>localhost</accesshost><accesshost>%</accesshost></dbuser>
<dbuser name="exuser_statsro"><password type="encrypted">` + pgMD5 + `</password></dbuser></database></databases>
<certificates><certificate><certificate-data>` + cert + `</certificate-data><private-key>` + key + `</private-key></certificate></certificates>
<phosting www-root="/var/www/vhosts/example.com/httpdocs"><preferences><sysuser name="exuser" home="/var/www/vhosts/example.com" shell="/bin/bash"><password type="plain">acct-secret-3</password></sysuser></preferences>
<limits-and-permissions><scripting php_handler_id="plesk-php83-fpm"/></limits-and-permissions></phosting>
</domain></migration-dump>`
	arc := mkTar(t,
		pleskArc(t, "domains/example.com/backup_user-data_"+pleskTS+".tgz", file("httpdocs/index.php", "x")),
		pleskArc(t, "domains/example.com/databases/exuser_wp_1/backup_sqldump_"+pleskTS+".tgz", file("dump.sql", "-- wp\n")),
		pleskArc(t, "domains/example.com/databases/exuser_stats_1/backup_sqldump_"+pleskTS+".tgz", file("dump.sql", "-- stats\n")),
		pleskArc(t, "domains/example.com/backup_domainmail_"+pleskTS+".tgz", file("info/Maildir/cur/1"+mdName, "m")),
		file("domains/example.com/backup_info_"+pleskTS+".xml", xml),
	)
	res, _, _ := readInto(t, arc, ProductAuto)
	if res.Bundle.Shell != "jailed" || len(res.Bundle.Holds) != 0 {
		t.Fatalf("bundle: %+v", res.Bundle)
	}
	// PostgreSQL roles have no client host, so each is listed once.
	var pg []DBUser
	for _, d := range res.Bundle.Databases {
		if d.Name == "exuser_stats" {
			pg = d.Users
		}
	}
	if len(pg) != 2 || pg[0].Name != "exuser_statsu" || pg[0].Host != "localhost" || !scramOf(t, pg[0].PasswordHash, "pg-secret-3") ||
		pg[1] != (DBUser{Name: "exuser_statsro", Host: "localhost", PasswordHash: pgMD5}) {
		t.Fatalf("PostgreSQL users: %+v", pg)
	}
	r := dryRun(t, res)
	dbs := map[string]string{}
	for _, d := range r.Databases {
		dbs[d.DbUser] = fmt.Sprintf("%s %s %v %v", d.Engine, d.DbName, d.Compatible, d.HashPreserved)
	}
	if !r.ReadyToExecute || r.Account != "exuser" || !r.Settings.AccountHashPreserved || r.MailboxesPreserved != 1 || r.TLSCertsCount != 1 || len(r.DNSZones) != 1 ||
		!reflect.DeepEqual(dbs, map[string]string{
			"exuser_wpu":     "mariadb exuser_wp true true",
			"exuser_statsu":  "postgresql exuser_stats true true",
			"exuser_statsro": "postgresql exuser_stats false true",
		}) || !has(r.Warnings, "exuser_statsro", "MD5") {
		t.Fatalf("plan: %+v", r)
	}
	for _, d := range r.Domains {
		if d.DocrootRel != "httpdocs" || d.PhpVersion != "8.3" {
			t.Fatalf("domain %+v: the main site's folder and PHP", d)
		}
	}
	noSecrets(t, res, "mail-secret-3", "db-secret-3", "acct-secret-3", "pg-secret-3", b64("pg-secret-3"))
}

func TestNewFormatNames(t *testing.T) {
	for in, want := range map[string]Product{"plesk": ProductPlesk, "aaPanel": ProductAAPanel, "CWP": ProductCWP, "centoswebpanel": ProductCWP, "controlwebpanel": ProductCWP} {
		if got, err := ParseProduct(in); err != nil || got != want {
			t.Fatalf("%s -> %s %v", in, got, err)
		}
	}
	for name, want := range map[string]string{"Ex-User.1": "exuser1", "1st": "u1st", "root": "root1", "a_very_long_account_name_here": "a_very_long_acco", "---": "u"} {
		if got := deriveAccount(name); got != want || !agentAccount(got) && got != "u" {
			t.Fatalf("deriveAccount(%q) = %q, want %q", name, got, want)
		}
	}
	if accountFromDomain("www.shop.example.com") != "shop" || accountFromDomain("www.example") != "www" || accountFromDomain("mail.example.com") != "mail1" {
		t.Fatal("account names from domains")
	}
}
