package acctbackup

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/migration"
)

func TestNativeBackupCarriesDNSSECKeys(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	key := migration.DNSSECKey{Flags: 257, Algorithm: 13, Active: true, Published: true,
		Private: "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " + strings.Repeat("A", 43) + "=\n"}
	b.DNSSEC = []DNSSECZone{{Domain: "example.com", Keys: []migration.DNSSECKey{key}}}
	arc := write(t, ProductNative, b, home, dumps)

	plain, done, err := decompress(bytes.NewReader(arc))
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	tr := tar.NewReader(plain)
	mode, account := int64(-1), ""
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		body, _ := io.ReadAll(tr)
		switch h.Name {
		case "alice/dns/example.com.dnssec.json":
			mode = h.Mode
		case "alice/account.json":
			account = string(body)
		}
	}
	// Private keys, readable by their owner only, and not in account.json.
	if mode != 0o600 || account == "" || strings.Contains(account, "PrivateKey") || strings.Contains(account, `"dnssec"`) {
		t.Fatalf("mode %o, account.json %s", mode, account)
	}

	res, _, _ := readInto(t, arc, ProductAuto)
	if !reflect.DeepEqual(res.Bundle.DNSSEC, b.DNSSEC) {
		t.Fatalf("keys read back: %+v", res.Bundle.DNSSEC)
	}
	in := PlannerInputs(res)
	if in.Files["dnssec/example.com.json"] == "" {
		t.Fatalf("the planner gets no keys: %v", in.Files)
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: in, RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil || len(plan.Report.DNSSECZones) != 1 || plan.Report.DNSSECZones[0] != "example.com" {
		t.Fatalf("plan: %v %+v", err, plan.Report)
	}
	imported := false
	for _, op := range plan.Operations {
		var r struct{ Action, Domain string }
		_ = json.Unmarshal(op, &r)
		imported = imported || (r.Action == "import-dnssec-keys" && r.Domain == "example.com")
	}
	if !imported {
		t.Fatal("no key import step")
	}

	// The other panels' formats hold no keys, and say so.
	for _, p := range []Product{ProductCPanel, ProductDirectAdmin} {
		var buf bytes.Buffer
		st, err := Write(&buf, WriteOptions{Product: p, Bundle: b, HomeDir: home, DumpDir: dumps, Now: time.Unix(1765000000, 0)})
		if err != nil || !strings.Contains(strings.Join(st.Warnings, "\n"), "DNSSEC keys of example.com are kept only in AdiosPanel backups") {
			t.Fatalf("%s: %v %v", p, err, st)
		}
		if r, _, _ := readInto(t, buf.Bytes(), ProductAuto); len(r.Bundle.DNSSEC) != 0 || len(PlannerInputs(r).Files["dnssec/example.com.json"]) != 0 {
			t.Fatalf("%s carries keys", p)
		}
	}

	// Keys the agent would not take are left out, with a warning.
	b.DNSSEC[0].Keys[0].Private = strings.Replace(key.Private, "PrivateKey", "Engine", 1)
	var buf bytes.Buffer
	st, err := Write(&buf, WriteOptions{Product: ProductNative, Bundle: b, HomeDir: home, DumpDir: dumps, Now: time.Unix(1765000000, 0)})
	if err != nil || !strings.Contains(strings.Join(st.Warnings, "\n"), "DNSSEC keys of example.com are left out") {
		t.Fatalf("bad keys: %v %v", err, st)
	}
	res, _, _ = readInto(t, buf.Bytes(), ProductAuto)
	if len(res.Bundle.DNSSEC) != 0 {
		t.Fatalf("bad keys read back: %+v", res.Bundle.DNSSEC)
	}
}

func TestCPanelDNSSECKeysAreNamedNotRead(t *testing.T) {
	arc := mkTar(t,
		file("cpmove-bob/cp/bob", "DNS=example.com\n"),
		file("cpmove-bob/dnszones/example.com.db", "example.com. 3600 IN A 192.0.2.1\n"),
		file("cpmove-bob/dnssec_keys/example.com/12345_ksk.key", "Private-key-format: v1.3\n"),
		// A zone the backup does not have is not named.
		file("cpmove-bob/dnssec_keys/other.example/1_zsk.key", "Private-key-format: v1.3\n"),
	)
	res, _, _ := readInto(t, arc, ProductAuto)
	warned := strings.Join(res.Bundle.Warnings, "\n")
	if !strings.Contains(warned, "cPanel's DNSSEC keys for example.com, which are not read") || strings.Contains(warned, "other.example") {
		t.Fatalf("warnings: %s", warned)
	}
	if len(res.Bundle.DNSSEC) != 0 {
		t.Fatalf("keys read: %+v", res.Bundle.DNSSEC)
	}
	plan, err := migration.BuildDryRunPlan(migration.PlanRequest{Inputs: PlannerInputs(res), RunID: "run-1", SnapshotID: "snap-1"}, 40000, 100000, time.Unix(1765000000, 0))
	if err != nil || len(plan.Report.DNSSECZones) != 0 || strings.Count(strings.Join(plan.Report.Warnings, "\n"), "cPanel's DNSSEC keys") != 1 {
		t.Fatalf("plan: %v %+v", err, plan.Report)
	}
}
