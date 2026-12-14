package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	if err := run([]string{"pack", "--format", "adios", "--bundle", bpath, "--home", home, "--dumps", dumps}, nil, &native); err != nil {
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
	if rep.Product != "adios" || rep.Bundle.Account != "alice2" || len(rep.Dumps) != 1 || rep.PlannerInputs.Files["cp/alice2"] == "" {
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
	if err := run([]string{"pack", "--format", "hestia", "--bundle", bpath}, nil, &out); err == nil {
		t.Fatal("writing Hestia backups is not supported and must fail")
	}
}
