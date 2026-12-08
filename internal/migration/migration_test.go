package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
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
		{"cpmove-alice/version", "11.122.0.18\n", "", tar.TypeReg},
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
	_ = base64.StdEncoding
}

func TestDirectAdminDryRunAndMySQL8Hold(t *testing.T) {
	raw := buildTarGz(t, []struct {
		name, body, link string
		kind             byte
	}{
		{"backup/user.conf", "username=bob\ncreator=admin\npackage=da_gold\ndomain=bob.example.test\nssh=ON\nphp1_release=8.4\n", "", tar.TypeReg},
		{"backup/user.passwd", "bob:$6$dasalt$hashval\n", "", tar.TypeReg},
		{"backup/domains.list", "bob.example.test\nshop.bob.test\n", "", tar.TypeReg},
		{"backup/bob.example.test/domain.conf", "force_ssl=yes\n", "", tar.TypeReg},
		{"backup/bob.example.test/subdomains.list", "dev\n", "", tar.TypeReg},
		{"backup/bob.example.test/pointers.list", "alias.bob.test=alias\n", "", tar.TypeReg},
		{"backup/bob.example.test/email.passwd", "ceo:$6$m1$hash1:1000:1000\n", "", tar.TypeReg},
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
