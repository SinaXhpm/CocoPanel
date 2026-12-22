package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
)

func TestPackUnpackConvertInspect(t *testing.T) {
	work := t.TempDir()
	home := filepath.Join(work, "home")
	dumps := filepath.Join(work, "dumps")
	for p, body := range map[string]string{
		"home/public_html/index.php":        "<?php echo 1;",
		"home/mail/example.com/info/cur/m1": "Subject: x\n\ny",
		"dumps/mysql/alice_db.sql":          "CREATE TABLE t (id int);\n",
	} {
		full := filepath.Join(work, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	bundle := `{"format_version":1,"account":"alice","owner":"seller","primary_domain":"example.com",
		"domains":[{"name":"example.com","kind":"main","docroot_rel":"public_html"}],
		"mailboxes":[{"address":"info@example.com","password_hash":"$6$abcdefgh$abcdefghijklmnopqrstuv"}],
		"databases":[{"engine":"mysql","name":"alice_db","dump":"mysql/alice_db.sql"}]}`
	bpath := filepath.Join(work, "bundle.json")
	_ = os.WriteFile(bpath, []byte(bundle), 0o600)

	var native bytes.Buffer
	if err := run([]string{"pack", "--format", "coco", "--bundle", bpath, "--home", home, "--dumps", dumps}, nil, &native); err != nil {
		t.Fatal(err)
	}

	home2, dumps2 := t.TempDir(), t.TempDir()
	var out bytes.Buffer
	if err := run([]string{"unpack", "--home", home2, "--dumps", dumps2, "--account", "alice2"}, bytes.NewReader(native.Bytes()), &out); err != nil {
		t.Fatal(err)
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Product != "coco" || rep.Bundle.Account != "alice2" || len(rep.Dumps) != 1 || rep.PlannerInputs.Files["cp/alice2"] == "" {
		t.Fatalf("unpack report: %+v", rep)
	}
	if b, _ := os.ReadFile(filepath.Join(home2, "mail", "example.com", "info", "cur", "m1")); string(b) != "Subject: x\n\ny" {
		t.Fatal("mail not restored")
	}

	var cp bytes.Buffer
	if err := run([]string{"convert", "--to", "cpanel"}, bytes.NewReader(native.Bytes()), &cp); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := run([]string{"inspect"}, bytes.NewReader(cp.Bytes()), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"product":"cpanel"`) || !strings.Contains(out.String(), `"alice_db"`) {
		t.Fatalf("inspect of converted backup: %s", out.String())
	}

	// --input-in-home cannot leave the home.
	_ = os.WriteFile(filepath.Join(home2, "upload.tar.zst"), native.Bytes(), 0o600)
	out.Reset()
	if err := run([]string{"inspect", "--home", home2, "--input-in-home", "upload.tar.zst"}, nil, &out); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"inspect", "--home", home2, "--input-in-home", "../bundle.json"}, nil, &out); err == nil {
		t.Fatal("input outside the home was opened")
	}
	if err := run([]string{"pack", "--format", "plesk", "--bundle", bpath}, nil, &out); err == nil {
		t.Fatal("writing Plesk backups is not supported and must fail")
	}

	// Hestia and CyberPanel backups are written by pack and convert.
	for _, f := range []string{"hestia", "cyberpanel"} {
		var packed, converted bytes.Buffer
		if err := run([]string{"pack", "--format", f, "--bundle", bpath, "--home", home, "--dumps", dumps}, nil, &packed); err != nil {
			t.Fatalf("pack %s: %v", f, err)
		}
		if err := run([]string{"convert", "--to", f}, bytes.NewReader(native.Bytes()), &converted); err != nil {
			t.Fatalf("convert to %s: %v", f, err)
		}
		for _, arc := range [][]byte{packed.Bytes(), converted.Bytes()} {
			out.Reset()
			if err := run([]string{"inspect"}, bytes.NewReader(arc), &out); err != nil {
				t.Fatalf("inspect %s: %v", f, err)
			}
			if !strings.Contains(out.String(), `"product":"`+f+`"`) || !strings.Contains(out.String(), `"alice_db"`) || !strings.Contains(out.String(), `"info@example.com"`) {
				t.Fatalf("inspect of the %s backup: %s", f, out.String())
			}
		}
	}

	// --temp: pack and convert write their temporary files there, and
	// leave none behind.
	tmp := t.TempDir()
	if err := run([]string{"pack", "--format", "hestia", "--bundle", bpath, "--home", home, "--dumps", dumps, "--temp", filepath.Join(tmp, "missing")}, nil, &out); err == nil {
		t.Fatal("pack wrote without its temporary folder")
	}
	for _, args := range [][]string{
		{"pack", "--format", "hestia", "--bundle", bpath, "--home", home, "--dumps", dumps, "--temp", tmp},
		{"convert", "--to", "directadmin", "--temp", tmp},
	} {
		out.Reset()
		if err := run(args, bytes.NewReader(native.Bytes()), &out); err != nil {
			t.Fatalf("%s: %v", args[0], err)
		}
		if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
			t.Fatalf("%s left %v behind (%v)", args[0], left, err)
		}
	}
}

// The nightly off-server backup packs each account with "pack --format coco
// --compress none" from the account.json the agent writes, and "Bring back"
// copies that tar back unchanged; manual backups are packed the same way in
// each format. All of them check clean for their own account, so they
// restore as before.
func TestInspectChecksAgentBackups(t *testing.T) {
	work := t.TempDir()
	home, dumps := filepath.Join(work, "home"), filepath.Join(work, "dumps")
	for p, body := range map[string]string{
		"home/public_html/index.php":        "<?php echo 1;",
		"home/shop/index.html":              "shop",
		"home/mail/example.com/info/cur/m1": "Subject: x\n\ny",
		"dumps/mysql/alice_wp.sql":          "CREATE TABLE t (id int);\n",
	} {
		full := filepath.Join(work, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		_ = os.WriteFile(full, []byte(body), 0o644)
	}
	// The shape render_bundle (crates/coco-agent-core) writes, with the hash
	// kinds CocoPanel itself stores.
	bundle := `{"format_version":1,"source_product":"coco","created_at":1797199738,"account":"alice","owner":"seller",
	"plan":"starter","primary_domain":"example.com","password_hash":"$y$j9T$abcdefghijklmnopqrstu.$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP1",
	"shell":"sftp","suspended":false,"php_version":"8.4",
	"domains":[{"name":"example.com","kind":"main","docroot_rel":"public_html","php_version":null,"redirect_target":null,"force_https":true},
	{"name":"shop.example.net","kind":"addon","docroot_rel":"shop","php_version":"8.3","redirect_target":null,"force_https":false}],
	"mailboxes":[{"address":"info@example.com","password_hash":"{SHA512-CRYPT}$6$abcdefgh$abcdefghijklmnopqrstuvwxyz0123456789","quota_mib":500}],
	"forwarders":[{"source":"@example.com","destinations":["info@example.com"]}],
	"databases":[{"engine":"mysql","name":"alice_wp","users":[{"name":"alice_wpu","host":"localhost","password_hash":"*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"}],"dump":"mysql/alice_wp.sql"}],
	"dns_zones":[{"domain":"example.com","zone":"$TTL 3600\n@ IN A 192.0.2.10\n"}],"tls":[],
	"cron":["*/15 * * * * /usr/bin/php8.4 cron.php"],
	"ftp":[{"login":"deploy","password_hash":"$6$abcdefgh$abcdefghijklmnopqrstuvwxyz0123456789","dir_rel":"public_html"}],"warnings":[]}`
	bpath := filepath.Join(work, "account.json")
	_ = os.WriteFile(bpath, []byte(bundle), 0o600)

	check := func(name string, archive []byte, args ...string) *acctbackup.Check {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"inspect"}, args...), bytes.NewReader(archive), &out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var rep Report
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Check == nil {
			t.Fatalf("%s: the report has no check", name)
		}
		if rep.Check.HoldCount == 0 && !strings.Contains(out.String(), `"holds":[]`) {
			t.Fatalf("%s: holds must be a list, even an empty one", name)
		}
		return rep.Check
	}
	var nightly []byte
	for _, c := range []struct {
		name string
		args []string
	}{
		{"nightly", []string{"--format", "coco", "--compress", "none"}},
		{"coco", []string{"--format", "coco"}},
		{"cpanel", []string{"--format", "cpanel"}},
		{"directadmin", []string{"--format", "directadmin"}},
		{"hestia", []string{"--format", "hestia", "--temp", t.TempDir()}},
		{"cyberpanel", []string{"--format", "cyberpanel", "--temp", t.TempDir()}},
	} {
		var arc bytes.Buffer
		if err := run(append([]string{"pack", "--bundle", bpath, "--home", home, "--dumps", dumps}, c.args...), nil, &arc); err != nil {
			t.Fatalf("pack %s: %v", c.name, err)
		}
		if c.name == "nightly" {
			nightly = arc.Bytes()
		}
		if got := check(c.name, arc.Bytes(), "--account", "alice"); got.Version != acctbackup.CheckVersion || got.Account != "alice" || got.HoldCount != 0 {
			t.Fatalf("%s: %+v", c.name, *got)
		}
	}
	// Without --account the check is for the backup's own account.
	if got := check("nightly", nightly); got.Account != "alice" || got.HoldCount != 0 {
		t.Fatalf("own account: %+v", *got)
	}
	// Into another account, the database named after the old one is a hold.
	if got := check("nightly as bob", nightly, "--account", "bob"); got.Account != "bob" || got.HoldCount == 0 || !strings.Contains(strings.Join(got.Holds, " "), "alice_wp") {
		t.Fatalf("restored as bob: %q", got.Holds)
	}
	// unpack does not refuse or check: the agent decides before it starts.
	var out bytes.Buffer
	if err := run([]string{"unpack", "--home", t.TempDir(), "--dumps", t.TempDir(), "--account", "bob"}, bytes.NewReader(nightly), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), `"check"`) {
		t.Fatal("unpack printed a check")
	}
}
