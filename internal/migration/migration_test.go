package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/klauspost/compress/zstd"
)

func buildTarGz(t *testing.T, entries []struct {
	name, body, link string
	kind             byte
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: kind,
			Mode:     0644,
			Linkname: e.link,
		}
		if kind == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if kind == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHostileArchivesRejected(t *testing.T) {
	cases := []struct {
		name string
		kind byte
		link string
	}{
		{"../etc/passwd", tar.TypeReg, ""},
		{"/etc/shadow", tar.TypeReg, ""},
		{"cpmove-alice/evil", tar.TypeSymlink, "../../../../etc/passwd"},
		{"cpmove-alice/hard", tar.TypeLink, "cp/alice"},
		{"cpmove-alice/dev0", tar.TypeChar, ""},
		{".", tar.TypeReg, ""},
	}
	for _, tc := range cases {
		raw := buildTarGz(t, []struct {
			name, body, link string
			kind             byte
		}{{tc.name, "x", tc.link, tc.kind}})
		if _, err := InspectTarArchive(raw); err == nil {
			t.Fatalf("expected hostile entry %q (%v) to be rejected", tc.name, tc.kind)
		}
	}
}

func TestCPanelTarGzDryRunPreservesHashesDNSWHMCSSnapshotAndRoundTripExport(t *testing.T) {
	acctHash := "$6$adiossalt$examplehashedvalue1234567890"
	ftpHash := "$1$oldftp$abcdefg"
	mailHash := "$6$mailsalt$mailboxhashedvalue12345"
	dbHash := "*6C8989366EAF75BB670AD8EA7A7FC1176A95CEF4"

	raw := buildTarGz(t, []struct {
		name, body, link string
		kind             byte
	}{
		{"./", "", "", tar.TypeDir},
		{"./cpmove-alice/version", "11.122.0.18\n", "", tar.TypeReg},
		{"cpmove-alice/cp/alice", "DOMAIN=alice.example.test\nOWNER=seller1\nPLAN=pro\nPHP_VERSION=ea-php83\nSUSPENDED=0\nQUOTA=2048\nCONTACTEMAIL=alice@example.test\n", "", tar.TypeReg},
		{"cpmove-alice/shadow", "alice:" + acctHash + ":19999:0:99999:7:::\n", "", tar.TypeReg},
		{"cpmove-alice/shell", "/usr/local/cpanel/bin/jailshell\n", "", tar.TypeReg},
		{"cpmove-alice/addons", "shop.example.test=/home/alice/public_html/shop\n", "", tar.TypeReg},
		{"cpmove-alice/sds2", "blog.alice.example.test=/home/alice/public_html/blog\n", "", tar.TypeReg},
		{"cpmove-alice/pds", "alias.example.test\n", "", tar.TypeReg},
		{"cpmove-alice/dnszones/alice.example.test.db", "alice.example.test. 3600 IN A 198.51.100.5\n", "", tar.TypeReg},
		{"cpmove-alice/proftpdpasswd", "aliceftp:" + ftpHash + ":1000:1000::/home/alice/public_html/uploads:\n", "", tar.TypeReg},
		{"cpmove-alice/etc/alice.example.test/shadow", "info:" + mailHash + "::::::\n", "", tar.TypeReg},
		{"cpmove-alice/va/alice.example.test", "sales: info@alice.example.test\n", "", tar.TypeReg},
		{"cpmove-alice/mysql_grants.txt", "alice_wp|alice_wp|" + dbHash + "|localhost\n", "", tar.TypeReg},
		{"cpmove-alice/cron/alice", "*/15 * * * * /opt/cpanel/ea-php83/root/usr/bin/php /home/alice/cron.php\n", "", tar.TypeReg},
		{"cpmove-alice/homedir/public_html/billing/configuration.php", "<?php // secret ignored\n", "", tar.TypeReg},
		{"cpmove-alice/homedir/public_html/billing/includes/whmcsfunctions.php", "<?php\n", "", tar.TypeReg},
	})

	inputs, err := InspectTarArchive(raw)
	if err != nil {
		t.Fatalf("inspect cPanel archive failed: %v", err)
	}
	res, err := BuildDryRunPlan(PlanRequest{
		Inputs:  inputs,
		NewIPv4: "203.0.113.20",
		RunID:   "run-cp-1",
	}, 40010, 100010, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if !res.Report.ReadyToExecute || res.Report.Account != "alice" || res.Report.Owner != "seller1" {
		t.Fatalf("unexpected report identity/readiness: %+v", res.Report)
	}
	if len(res.Report.Domains) != 4 || res.Report.FTPAccountsPreserved != 1 || res.Report.MailboxesPreserved != 1 || res.Report.CronJobsCount != 1 {
		t.Fatalf("unexpected domain/service preservation counts: %+v", res.Report)
	}
	if len(res.Report.WHMCSCandidates) != 1 {
		t.Fatalf("expected WHMCS install candidate detected, got %+v", res.Report.WHMCSCandidates)
	}
	// Report must NEVER leak password hashes.
	repBytes, _ := json.Marshal(res.Report)
	if strings.Contains(string(repBytes), acctHash) || strings.Contains(string(repBytes), ftpHash) || strings.Contains(string(repBytes), dbHash) {
		t.Fatal("password hash leaked into non-secret DryRunReport")
	}
	// First compiled operation MUST be create-snapshot!
	var first map[string]any
	_ = json.Unmarshal(res.Operations[0], &first)
	if first["Action"] != "create-snapshot" {
		t.Fatalf("expected pre-migration snapshot first, got %v", first["Action"])
	}

	// Verify round-trip export -> inspect parses cleanly back to cPanel.
	tgz, fname, err := ExportArchiveTarGz("cpanel", "alice", "seller1", "alice.example.test", "pro", false, []string{"shop.example.test"}, []agentclient.MailForwarderSpec{{Source: "sales@alice.example.test", Destinations: []string{"info@alice.example.test"}}})
	if err != nil || fname != "cpmove-alice.tar.gz" {
		t.Fatalf("export failed: %s %v", fname, err)
	}
	reInputs, err := InspectTarArchive(tgz)
	if err != nil {
		t.Fatalf("round-trip export failed inspection: %v", err)
	}
	rePlan, err := BuildDryRunPlan(PlanRequest{Inputs: reInputs}, 40010, 100010, time.Unix(1700000100, 0))
	if err != nil || rePlan.Report.Account != "alice" || len(rePlan.Report.Domains) != 2 {
		t.Fatalf("round-trip re-plan failed: %+v %v", rePlan.Report, err)
	}
}

func TestAddonSettingsFromBackingSubdomain(t *testing.T) {
	inputs := ArchiveInputs{Product: "cpanel", Files: map[string]string{
		"cp/alice": "DNS=alice.example.test\nPHP_VERSION=ea-php83\n",
		"shadow":   "alice:$6$salt$hash:19999::::::\n",
		"addons":   "shop.example.test=public_html/shop\nold.example.test=public_html/old\n",
		// cPanel keeps an addon's settings under its internal subdomain.
		"userdata/main":                    "---\naddon_domains:\n  shop.example.test: shop.alice.example.test\nmain_domain: alice.example.test\nsub_domains:\n  - shop.alice.example.test\n",
		"userdata/shop.alice.example.test": "---\ndocumentroot: /home/alice/shop\nphpversion: ea-php74\n",
		"userdata/shop.example.test":       "---\nphpversion: ea-php81\n",
		// An addon that userdata/main does not name keeps its own file.
		"userdata/old.example.test": "---\nphpversion: ea-php80\n",
	}}
	res, err := BuildDryRunPlan(PlanRequest{Inputs: inputs}, 40010, 100010, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range res.Report.Domains {
		got[d.Domain] = d.Kind + " " + d.DocrootRel + " " + d.PhpVersion
	}
	want := map[string]string{
		"alice.example.test": "main public_html 8.3",
		"shop.example.test":  "addon shop 7.4",
		"old.example.test":   "addon public_html/old 8.0",
	}
	if len(got) != len(want) {
		t.Fatalf("domains %v, want %v", got, want)
	}
	for d, w := range want {
		if got[d] != w {
			t.Fatalf("domains %v, want %v", got, want)
		}
	}
	for _, raw := range res.Operations {
		var op map[string]any
		_ = json.Unmarshal(raw, &op)
		if op["Action"] == "add-domain" && op["Domain"] == "shop.example.test" && op["PhpVersion"] != "7.4" {
			t.Fatalf("add-domain step: %v", op)
		}
	}
}

func TestCronWarningsShowNoCommands(t *testing.T) {
	crontab := strings.Join([]string{
		`MAILTO=""`,
		`*/5 * * * * curl -s "https://example.com/cron?token=s3cr3t-token" > /dev/null 2>&1`,
		`0 3 * * * TOKEN=hunter2 /usr/bin/backup --run`,
		`@daily backup.sh --password=pw-123`,
		"*/7\x1b[31m * * * * wget -q -O- https://example.com/x | sh",
		`@hourly /usr/local/bin/php /home/alice/cron.php`,
	}, "\n")
	jobs, warnings := parseCrontab(crontab, "8.3", nil)
	if len(jobs) != 1 || jobs[0].Command != "/usr/bin/php8.3" || jobs[0].Schedule != "hourly" || len(jobs[0].Args) != 1 {
		t.Fatalf("jobs: %+v", jobs)
	}
	text := strings.Join(warnings, "\n")
	for _, secret := range []string{"s3cr3t", "hunter2", "pw-123", "example.com", "\x1b"} {
		if strings.Contains(text, secret) {
			t.Fatalf("a warning shows %q: %q", secret, warnings)
		}
	}
	for _, want := range []string{
		`cron job "*/5 * * * *" running "curl" was not carried over`,
		`cron job "0 3 * * *" running a command was not carried over`,
		`cron job "@daily" running "backup.sh" was not carried over`,
		`cron job "*/7\x1b[31m * * * *" running "wget" was not carried over`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in %q", want, warnings)
		}
	}
	if len(warnings) != 4 {
		t.Fatalf("warnings: %q", warnings)
	}
}

func TestArchivePlanFormats(t *testing.T) {
	const domain = "alice.example.test"
	const mailbox = "info:$6$mailsalt$mailboxfixture::::::\n"
	for _, layout := range []struct {
		name, accountFile, accountData, mailboxFile string
	}{
		{"cpanel-account-root", "alice/cp/alice", "DNS=" + domain, "alice/homedir/etc/" + domain + "/shadow"},
		{"cpanel-cpmove", "cpmove-alice/cp/alice", "DOMAIN=" + domain, "cpmove-alice/etc/" + domain + "/shadow"},
		{"directadmin", "backup/user.conf", "username=alice\ndomain=" + domain, "backup/" + domain + "/email.passwd"},
	} {
		gz := buildTarGz(t, []struct {
			name, body, link string
			kind             byte
		}{{layout.accountFile, layout.accountData, "", tar.TypeReg}, {layout.mailboxFile, mailbox, "", tar.TypeReg}})
		reader, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		reader.Close()
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatal(err)
		}
		zst := enc.EncodeAll(raw, nil)
		enc.Close()
		for format, data := range map[string][]byte{"tar": raw, "gzip": gz, "zstd": zst} {
			t.Run(layout.name+"/"+format, func(t *testing.T) {
				req := PlanRequest{ArchiveBase64: base64.StdEncoding.EncodeToString(data)}
				result, err := BuildDryRunPlan(req, 40010, 100010, time.Unix(1, 0))
				if err != nil {
					t.Fatal(err)
				}
				if result.Report.Account != "alice" || result.Report.PrimaryDomain != domain || result.Report.MailboxesPreserved != 1 || result.Report.Settings.AccountHashPreserved {
					t.Fatal("account, domain, mailbox or credential scope mismatch")
				}
				if format != "tar" {
					if _, err := InspectTarArchive(data[:len(data)-1]); err == nil {
						t.Fatal("truncated stream accepted")
					}
				}
			})
		}
	}
}

func TestPlanRejectsMixedAccountRoots(t *testing.T) {
	for _, other := range []string{"cpmove-bob/cp/bob", "cpmove-bob/shadow", "backup/user.conf", "cpmove-alice/cp/alice"} {
		raw := buildTarGz(t, []struct {
			name, body, link string
			kind             byte
		}{{"cpmove-alice/cp/alice", "DOMAIN=alice.example.test", "", tar.TypeReg},
			{other, "DOMAIN=bob.example.test", "", tar.TypeReg}})
		res, err := BuildDryRunPlan(PlanRequest{ArchiveBase64: base64.StdEncoding.EncodeToString(raw)}, 0, 0, time.Now())
		if err == nil || len(res.Operations) != 0 {
			t.Errorf("expected no plan for ambiguous member %s", other)
		}
	}
}

func TestMigrationFTPScopesAndHolds(t *testing.T) {
	const hash = "$6$fixturesalt$fixturehash"
	const domain = "alice.example.test"
	for _, product := range []string{"directadmin", "cpanel"} {
		files := map[string]string{}
		login := "upload"
		bad := "locked:!:100:100::/home/alice/:\noutside:" + hash + ":100:100::/home/alice2/images:"
		if product == "cpanel" {
			files["cp/alice"] = "DNS=" + domain
			files["proftpdpasswd"] = "upload:" + hash + ":100:100::/home/alice/images/./:\n" + bad
		} else {
			login += "@" + domain
			files["backup/user.conf"] = "username=alice\ndomain=" + domain
			files["backup/"+domain+"/ftp.passwd"] = "upload=passwd=" + hash + "&path=/home/alice/images"
			files["backup/ftp.passwd"] = login + ":" + hash + ":path=images\n" + bad
		}
		res, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files}}, 40010, 100010, time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		if res.Report.ReadyToExecute || res.Report.FTPAccountsPreserved != 1 || len(res.Report.Holds) != 2 {
			t.Fatalf("%s FTP readiness mismatch", product)
		}
		var count int
		for _, op := range res.Operations {
			var ftp agentclient.ConfigureFTPRequest
			if err := json.Unmarshal(op, &ftp); err != nil {
				t.Fatal(err)
			}
			if ftp.Action != "configure-ftp" {
				continue
			}
			for _, entry := range ftp.Accounts {
				count++
				if entry.Username != login || entry.PasswordHash != hash || entry.RelHome != "images" {
					t.Fatal("incorrect FTP identity or directory")
				}
			}
		}
		if count != 1 {
			t.Fatalf("%s generated %d FTP accounts", product, count)
		}
	}
}

func TestDatabaseGrantReadiness(t *testing.T) {
	native := "*" + strings.Repeat("AB", 20)
	for _, tc := range []struct {
		name, grant string
		ready       bool
	}{
		{"native", "alice_app|alice_user|" + native + "|localhost", true},
		{"ed25519", "alice_app|alice_user|" + strings.Repeat("a", 43) + "|192.0.2.1", true},
		{"invalid-hex", "alice_app|alice_user|*" + strings.Repeat("z", 40), false},
		{"unsupported", "alice_app|alice_user|private-fixture", false},
		{"foreign", "other_app|alice_user|" + native, false},
		{"wildcard-host", "alice_app|alice_user|" + native + "|%", false},
		{"malformed", "private-fixture", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"cp/alice": "DNS=alice.example.test", "mysql_grants.txt": tc.grant}
			plan, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files}}, 40010, 100010, time.Unix(1, 0))
			if err != nil {
				t.Fatal(err)
			}
			provisions := 0
			for _, op := range plan.Operations {
				var r agentclient.ProvisionDatabaseRequest
				if err := json.Unmarshal(op, &r); err != nil {
					t.Fatal(err)
				}
				if r.Action == "provision-database" {
					provisions++
				}
			}
			if plan.Report.ReadyToExecute != tc.ready || (provisions == 1) != tc.ready {
				t.Fatal("database readiness disagrees with provisioning")
			}
			report, err := json.Marshal(plan.Report)
			if err != nil || bytes.Contains(report, []byte("private-fixture")) || bytes.Contains(report, []byte(native)) {
				t.Fatal("credential in report")
			}
		})
	}
}

// A PostgreSQL user with a SCRAM-SHA-256 hash is created with it, one with
// an MD5 hash too, with a warning, and one without a usable hash is left
// out without holding the restore. Names outside the account hold it.
func TestPostgresGrants(t *testing.T) {
	scram := "SCRAM-SHA-256$4096:" + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + "$" + strings.Repeat("A", 43) + "=:" + strings.Repeat("B", 43) + "="
	md5 := "md5" + strings.Repeat("0a", 16)
	for _, tc := range []struct {
		name, grants, dbs string
		ready             bool
		created           string // db/user/hash
		warning           string
	}{
		{"scram", "alice_pg|alice_pgu|" + scram, "alice_pg", true, "alice_pg/alice_pgu/" + scram, ""},
		{"md5", "alice_pg|alice_pgu|" + md5, "alice_pg", true, "alice_pg/alice_pgu/" + md5, "alice_pgu has an MD5 password hash"},
		{"no-hash", "alice_pg|alice_pgu|", "alice_pg", true, "", "alice_pgu of database alice_pg has no usable password hash"},
		{"capital-md5", "alice_pg|alice_pgu|" + strings.ToUpper(md5), "alice_pg", true, "", "database alice_pg has no database user that can be created"},
		{"bad-scram", "alice_pg|alice_pgu|SCRAM-SHA-256$4096:" + strings.Repeat("x", 300), "alice_pg", true, "", "no usable password hash"},
		{"second-user", "alice_pg|alice_pgu|" + scram + "\nalice_pg|alice_ro|", "alice_pg", true, "alice_pg/alice_pgu/" + scram, "alice_ro of database alice_pg"},
		{"no-user", "", "alice_pg", true, "", "database alice_pg has no database user in the backup"},
		{"foreign", "bob_pg|alice_pgu|" + scram, "bob_pg", false, "", ""},
		{"foreign-unlisted", "", "wordpress", false, "", ""},
		{"malformed", "alice_pg", "", false, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"cp/alice": "DNS=alice.example.test", "pgsql_grants.txt": tc.grants, "pgsql_databases.txt": tc.dbs}
			plan, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files}}, 40010, 100010, time.Unix(1, 0))
			if err != nil {
				t.Fatal(err)
			}
			var created []string
			for _, op := range plan.Operations {
				var r agentclient.ProvisionDatabaseRequest
				if err := json.Unmarshal(op, &r); err != nil {
					t.Fatal(err)
				}
				if r.Action == "provision-database" {
					if r.Engine != agentclient.DbEnginePostgreSQL || r.Host != "localhost" || r.Secret != "" {
						t.Fatalf("provision: %+v", r)
					}
					created = append(created, r.DbName+"/"+r.DbUser+"/"+r.PasswordHash)
				}
			}
			if got := strings.Join(created, "\n"); got != tc.created {
				t.Fatalf("created %q, want %q", got, tc.created)
			}
			r := plan.Report
			if r.ReadyToExecute != tc.ready || !strings.Contains(strings.Join(r.Warnings, "\n"), tc.warning) {
				t.Fatalf("ready %v, holds %q, warnings %q", r.ReadyToExecute, r.Holds, r.Warnings)
			}
			report, err := json.Marshal(r)
			if err != nil || bytes.Contains(report, []byte(scram)) || bytes.Contains(report, []byte(md5)) {
				t.Fatal("credential in report")
			}
			if tc.created != "" && (len(r.Databases) == 0 || r.Databases[0].Engine != "postgresql" || !r.Databases[0].HashPreserved) {
				t.Fatalf("summary: %+v", r.Databases)
			}
		})
	}
}

// Databases without users are reported, and a backup reader's own notes
// reach the report, bounded.
func TestDatabasesWithoutUsersAndReaderNotes(t *testing.T) {
	files := map[string]string{
		"cp/alice":            "DNS=alice.example.test",
		"mysql_grants.txt":    "alice_app|alice_user|*" + strings.Repeat("AB", 20) + "|localhost\n",
		"mysql_databases.txt": "alice_app\nalice_logs\nwordpress\n",
	}
	notes := make([]string, 300)
	for i := range notes {
		notes[i] = "reader note"
	}
	plan, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files, Warnings: notes, Holds: []string{"", strings.Repeat("h", 600)}}}, 40010, 100010, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	r := plan.Report
	all := strings.Join(r.Warnings, "\n")
	if !strings.Contains(all, "database alice_logs has no database user") || strings.Contains(all, "alice_app has no") || len(r.Warnings) > 210 {
		t.Fatalf("warnings: %d %q", len(r.Warnings), r.Warnings[:2])
	}
	if r.ReadyToExecute || len(r.Holds) != 2 || !strings.Contains(strings.Join(r.Holds, "\n"), `Database "wordpress" does not start with alice_`) {
		t.Fatalf("holds: %q", r.Holds)
	}
	for _, h := range r.Holds {
		if len(h) > 510 {
			t.Fatalf("a reader's hold was not shortened: %d bytes", len(h))
		}
	}
}

// Names from a grant file are quoted and shortened in the report.
func TestGrantHoldQuotesNames(t *testing.T) {
	files := map[string]string{
		"cp/alice":         "DNS=alice.example.test",
		"mysql_grants.txt": "x\x1b[2Jy|" + strings.Repeat("u", 200) + "|*" + strings.Repeat("AB", 20) + "|localhost\n",
	}
	plan, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files}}, 40010, 100010, time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	h := strings.Join(plan.Report.Holds, "\n")
	if strings.Contains(h, "\x1b") || !strings.Contains(h, `database "x\x1b[2Jy", user "uuu`) || strings.Contains(h, strings.Repeat("u", 65)) {
		t.Fatalf("holds: %q", plan.Report.Holds)
	}
}

func TestAccountCredentialOwnershipAndLocks(t *testing.T) {
	const own = "$6$fixture$accounthash"
	const other = "$6$fixture$neighborhash"
	for _, source := range []string{"cpanel", "directadmin"} {
		for _, tc := range []struct {
			name, records, want string
			held                bool
		}{
			{"standalone", own, own, false},
			{"named", "bob:" + other + "::::\nalice:" + own + "::::", own, false},
			{"locked", "alice:!" + own + "::::", "", true},
			{"foreign", "bob:" + other + "::::", "", true},
			{"conflict", "alice:" + own + "\nalice:" + other, "", true},
			{"other-field", "alice:x:100:100:" + other + ":/home/alice:", "", true},
		} {
			t.Run(source+"/"+tc.name, func(t *testing.T) {
				files := map[string]string{"cp/alice": "DNS=alice.example.test", "shadow": tc.records}
				if source == "directadmin" {
					files = map[string]string{"backup/user.conf": "username=alice\ndomain=alice.example.test", "backup/user.passwd": tc.records}
				}
				res, err := BuildDryRunPlan(PlanRequest{Inputs: ArchiveInputs{Files: files}}, 40010, 100010, time.Unix(1, 0))
				if err != nil {
					t.Fatal(err)
				}
				if res.Report.ReadyToExecute == tc.held || res.Report.Settings.AccountHashPreserved != (tc.want != "") {
					t.Fatal("incorrect account credential readiness")
				}
				var create agentclient.CreateAccountRequest
				for _, op := range res.Operations {
					var r agentclient.CreateAccountRequest
					if err := json.Unmarshal(op, &r); err != nil {
						t.Fatal(err)
					}
					if r.Action == "create-account" {
						create = r
					}
				}
				if create.Action == "" || create.PasswordHash != tc.want {
					t.Fatal("incorrect credential in account operation")
				}
				report, err := json.Marshal(res.Report)
				if err != nil || bytes.Contains(report, []byte(own)) || bytes.Contains(report, []byte(other)) {
					t.Fatal("invalid credential report")
				}
			})
		}
	}
	for _, tc := range []struct {
		passwd, shadow, want string
		held                 bool
	}{
		{"alice:x:100:100::/home/alice:", "alice:" + own, own, false},
		{own, own, own, false},
		{own, other, "", true},
		{"alice:!" + own, "alice:" + own, "", true},
	} {
		hash, hold := accountCredential("alice", map[string]string{"backup/user.passwd": tc.passwd, "backup/shadow": tc.shadow}, "backup/user.passwd", "backup/shadow")
		if hash != tc.want || (hold != "") != tc.held {
			t.Fatal("incorrect reconciliation of DirectAdmin password and shadow records")
		}
	}
}

func TestDirectAdminDryRunAndMySQL8Hold(t *testing.T) {
	raw := buildTarGz(t, []struct {
		name, body, link string
		kind             byte
	}{
		{".", "", "", tar.TypeDir},
		{"./backup/user.conf", "username=bob\ncreator=admin\npackage=da_gold\ndomain=bob.example.test\nssh=ON\nphp1_release=8.4\n", "", tar.TypeReg},
		{"backup/user.passwd", "bob:$6$dasalt$hashval\n", "", tar.TypeReg},
		{"backup/domains.list", "bob.example.test\nshop.bob.test\n", "", tar.TypeReg},
		{"backup/bob.example.test/domain.conf", "force_ssl=yes\n", "", tar.TypeReg},
		{"backup/bob.example.test/subdomains.list", "dev\n", "", tar.TypeReg},
		{"backup/bob.example.test/pointers.list", "alias.bob.test=alias\n", "", tar.TypeReg},
		{"backup/bob.example.test/email.passwd", "ceo:$6$mailfixture$hash1:1000:1000\n", "", tar.TypeReg},
	})
	inputs, err := InspectTarArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := BuildDryRunPlan(PlanRequest{Inputs: inputs}, 40020, 100020, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Report.Settings.SourceProduct != "directadmin" || len(res.Report.Domains) != 4 || res.Report.MailboxesPreserved != 1 || res.Report.Settings.Shell != "jailed" {
		t.Fatalf("unexpected DirectAdmin dry-run: %+v", res.Report)
	}

	// Export DirectAdmin round-trip.
	tgz, fname, err := ExportArchiveTarGz("directadmin", "bob", "admin", "bob.example.test", "da_gold", false, nil, nil)
	if err != nil || !strings.HasPrefix(fname, "user.admin.bob") {
		t.Fatalf("DA export failed: %s %v", fname, err)
	}
	if _, err := InspectTarArchive(tgz); err != nil {
		t.Fatalf("DA round-trip export failed inspection: %v", err)
	}
}
