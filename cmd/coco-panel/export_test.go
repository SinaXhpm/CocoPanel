package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/migration"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

func TestInspectMigrationHoldsUnusableMailboxes(t *testing.T) {
	const domain = "alice.example.test"
	const secret = "unrecognized-test-credential"
	const preserved = "{CRYPT}$6$mailfixture$examplevalue"
	for _, source := range []struct{ accountFile, config, mailFile string }{
		{"cp/alice", "DNS=" + domain, "homedir/etc/" + domain + "/shadow"},
		{"backup/user.conf", "username=alice\ndomain=" + domain, "backup/" + domain + "/email.passwd"},
	} {
		var data bytes.Buffer
		tw := tar.NewWriter(&data)
		for path, content := range map[string]string{
			source.accountFile: source.config,
			source.mailFile:    "working:" + preserved + "\nlocked:!\nunknown:" + secret + "\nmalformed\n",
		} {
			if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0600, Size: int64(len(content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(content)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "source.tar")
		if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := run([]string{"inspect-migration", "-archive", path}, &output); err == nil {
			t.Fatal("expected unresolved mailbox holds")
		}
		var result struct{ Metadata migration.DryRunReport }
		if err := json.Unmarshal(output.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		r := result.Metadata
		if r.ReadyToExecute || r.MailboxesPreserved != 1 || len(r.Holds) != 3 || strings.Contains(r.CustomerNotice, "Migration ready") {
			t.Fatal("incorrect mailbox readiness report")
		}
		for _, private := range []string{secret, preserved} {
			if strings.Contains(output.String(), private) {
				t.Fatal("credential in report")
			}
		}
	}
}

func TestInspectMigrationReportsNativeDatabaseMembers(t *testing.T) {
	for _, tc := range []struct {
		marker, config, member string
		held                   bool
	}{
		{"cpmove-alice/cp/alice", "DNS=alice.example.test", "cpmove-alice/mysql/alice_app.sql", true},
		{"cp/alice", "DNS=alice.example.test", "mysql.sql", true},
		{"cp/alice", "DNS=alice.example.test", "psql/alice_app.tar", true},
		{"backup/user.conf", "username=alice\ndomain=alice.example.test", "backup/alice_app.conf", true},
		{"backup/user.conf", "username=alice\ndomain=alice.example.test", "backup/alice_app.sql", true},
		{"backup/user.conf", "username=alice\ndomain=alice.example.test", "domains/alice.example.test/public_html/demo.sql", false},
	} {
		t.Run(tc.member, func(t *testing.T) {
			var data bytes.Buffer
			tw := tar.NewWriter(&data)
			for name, body := range map[string]string{tc.marker: tc.config, tc.member: "private-database-fixture"} {
				if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(body))}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write([]byte(body)); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "input.tar")
			if err := os.WriteFile(path, data.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err := run([]string{"inspect-migration", "-archive", path}, &out)
			if (err != nil) != tc.held {
				t.Fatal("unexpected inspection status", err)
			}
			var result struct{ Metadata migration.DryRunReport }
			if err := json.Unmarshal(out.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Metadata.ReadyToExecute == tc.held || len(result.Metadata.Holds) > 1 || strings.Contains(out.String(), "private-database-fixture") {
				t.Fatal("unexpected database report")
			}
		})
	}
}

func TestExportMetadataRoundTrips(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	acct := panelauth.ManagedAccount{Account: "alice", Owner: "seller", Domain: "alice.example.test", Plan: "pro", Suspended: true, Domains: `["shop.example.test"]`}
	if err := store.UpsertManagedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"sales@alice.example.test": {"info@alice.example.test", "outside@example.test"},
		"@shop.example.test":       {"info@alice.example.test"},
	}
	for src, dest := range want {
		if err := store.UpsertMailForwarder(ctx, panelauth.MailForwarderRecord{Account: acct.Account, Owner: acct.Owner, Source: src, Destinations: dest}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.UpsertMailForwarder(ctx, panelauth.MailForwarderRecord{Account: "neighbor", Owner: "other", Source: "info@neighbor.example.test", Destinations: []string{"private@example.test"}}); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"cpanel", "directadmin"} {
		t.Run(format, func(t *testing.T) {
			var data bytes.Buffer
			if err := run([]string{"export-metadata", "-state", dir, "-account", acct.Account, "-format", format}, &data); err != nil {
				t.Fatal(err)
			}
			archivePath := filepath.Join(t.TempDir(), "backup.tar.gz")
			if err := os.WriteFile(archivePath, data.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			var inspection bytes.Buffer
			unusedState := filepath.Join(t.TempDir(), "unused")
			if err := run([]string{"inspect-migration", "-archive", archivePath, "-state", unusedState}, &inspection); err != nil {
				t.Fatal(err)
			}
			var summary struct {
				Scope    string                 `json:"scope"`
				Metadata migration.DryRunReport `json:"metadata"`
			}
			if err := json.Unmarshal(inspection.Bytes(), &summary); err != nil || summary.Scope != "metadata_only" || summary.Metadata.ForwardersCount != len(want) {
				t.Fatal("inspection did not report the exported metadata")
			}
			if _, err := os.Stat(unusedState); !os.IsNotExist(err) {
				t.Fatal("inspection unexpectedly accessed panel state")
			}
			input, err := migration.InspectTarArchive(data.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: input}, 40010, 100010, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			r := plan.Report
			if r.Settings.SourceProduct != format || r.Account != acct.Account || r.Owner != acct.Owner || r.TargetPlan != acct.Plan || !r.Settings.Suspended || r.PrimaryDomain != acct.Domain || len(r.Domains) != 2 || r.ForwardersCount != len(want) {
				t.Fatalf("metadata mismatch: %+v", r)
			}
			kinds := map[string]string{}
			for _, d := range r.Domains {
				kinds[d.Domain] = d.Kind
			}
			if kinds[acct.Domain] != "main" || kinds["shop.example.test"] != "addon" {
				t.Fatalf("recovered domains: %v", kinds)
			}
			got := map[string][]string{}
			for _, op := range plan.Operations {
				var mail agentclient.ConfigureMailRequest
				if err := json.Unmarshal(op, &mail); err != nil {
					t.Fatal(err)
				}
				if mail.Action == "configure-mail" {
					for _, fwd := range mail.Forwarders {
						got[fwd.Source] = fwd.Destinations
					}
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("recovered routes %v, want %v", got, want)
			}
		})
	}
}

// A second run of the installer gives the admin login it made a new
// password, until somebody has signed in with it.
func TestBootstrapAgain(t *testing.T) {
	// The panel makes the folder itself: on Linux it refuses one others can read,
	// as t.TempDir() is.
	dir := filepath.Join(t.TempDir(), "state")
	var out bytes.Buffer
	boot := func(password string, args ...string) error {
		t.Setenv("COCO_PANEL_PASSWORD", password)
		out.Reset()
		return run(append([]string{"bootstrap", "-state", dir, "-username", "admin"}, args...), &out)
	}
	if err := boot("first-password-1"); err != nil {
		t.Fatal(err)
	}
	var made struct {
		URI string `json:"totp_uri"`
	}
	if err := json.Unmarshal(out.Bytes(), &made); err != nil {
		t.Fatal(err)
	}
	_, secret, _ := strings.Cut(made.URI, "secret=")
	secret, _, _ = strings.Cut(secret, "&")
	if err := boot("second-password-2"); err == nil {
		t.Fatal("a second login of the same name was made")
	}
	if err := boot("second-password-2", "-again"); err != nil {
		t.Fatal(err)
	}
	if err := boot("x", "-again"); err == nil {
		t.Fatal("a short password was taken")
	}
	ctx := context.Background()
	store, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !store.CheckUserPassword(ctx, "admin", "second-password-2") || store.CheckUserPassword(ctx, "admin", "first-password-1") {
		t.Fatal("the password was not changed")
	}
	// Once it has signed in with two factors, it is somebody's login.
	code, err := panelauth.ComputeTOTP(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnableTOTP(ctx, "admin", code); err != nil {
		t.Fatal(err)
	}
	store.Close()
	if err := boot("third-password-3", "-again"); err != nil || !strings.Contains(out.String(), `"password":"kept"`) {
		t.Fatalf("a login in use: %v %s", err, out.String())
	}
	if err := boot("third-password-3", "-again", "-role", "reseller"); err == nil {
		t.Fatal("a login of another role got a new password")
	}
	store, err = panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if !store.CheckUserPassword(ctx, "admin", "second-password-2") {
		t.Fatal("a login in use got a new password")
	}
	// Without a login yet, -again makes it.
	t.Setenv("COCO_PANEL_PASSWORD", "fourth-password-4")
	if err := run([]string{"bootstrap", "-state", filepath.Join(t.TempDir(), "state"), "-username", "admin", "-again"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}
