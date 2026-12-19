package migration

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func ecKey(fill string) string {
	return "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " + strings.Repeat(fill, 43) + "=\n"
}

func keyFile(t *testing.T, keys ...DNSSECKey) string {
	t.Helper()
	raw, err := json.Marshal(DNSSECKeyFile{Keys: keys})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDNSSECKeyFiles(t *testing.T) {
	csk := DNSSECKey{Flags: 257, Algorithm: 13, Active: true, Published: true, Private: ecKey("A")}
	zsk := DNSSECKey{Flags: 256, Algorithm: 13, Active: true, Published: true, Private: ecKey("B")}
	if keys, err := ParseDNSSECKeyFile(keyFile(t, csk, zsk)); err != nil || len(keys) != 2 {
		t.Fatalf("a good file: %v %v", keys, err)
	}
	rsa := DNSSECKey{Flags: 257, Algorithm: 8, Active: true, Published: true, Private: "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n" +
		"Modulus: " + strings.Repeat("A", 344) + "\nPublicExponent: AQAB\nPrivateExponent: " + strings.Repeat("B", 344) +
		"\nPrime1: " + strings.Repeat("C", 172) + "\nPrime2: " + strings.Repeat("D", 172) + "\nExponent1: " + strings.Repeat("E", 172) +
		"\nExponent2: " + strings.Repeat("F", 172) + "\nCoefficient: " + strings.Repeat("G", 172) + "\n"}
	if _, err := ParseDNSSECKeyFile(keyFile(t, rsa)); err != nil {
		t.Fatalf("an RSA key: %v", err)
	}
	with := func(k DNSSECKey, f func(*DNSSECKey)) DNSSECKey { f(&k); return k }
	for name, c := range map[string]struct {
		file string
		why  string
	}{
		"an HSM key":          {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private += "Engine: pkcs11\n" })), "field"},
		"a label":             {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private = strings.Replace(k.Private, "PrivateKey", "Label", 1) })), "field"},
		"a field twice":       {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private += "PrivateKey: " + strings.Repeat("C", 43) + "=\n" })), "twice"},
		"a short key":         {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private = ecKey("A")[:len(ecKey("A"))-6] + "AA==\n" })), ""},
		"not base64":          {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private = strings.Replace(k.Private, "AAAA", "A$AA", 1) })), "base64"},
		"another algorithm":   {keyFile(t, with(csk, func(k *DNSSECKey) { k.Algorithm = 15 })), "algorithm"},
		"an old algorithm":    {keyFile(t, with(csk, func(k *DNSSECKey) { k.Algorithm = 5 })), "not used"},
		"odd flags":           {keyFile(t, with(csk, func(k *DNSSECKey) { k.Flags = 385 })), "flags"},
		"no format line":      {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private = strings.TrimPrefix(k.Private, "Private-key-format: v1.2\n") })), "Private-key-format"},
		"control characters":  {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private += "\x1b[2J" })), "characters"},
		"a huge key":          {keyFile(t, with(csk, func(k *DNSSECKey) { k.Private += strings.Repeat("x", 9000) })), "too large"},
		"no active SEP key":   {keyFile(t, zsk), "SEP"},
		"active, unpublished": {keyFile(t, csk, with(zsk, func(k *DNSSECKey) { k.Published = false })), "published"},
		"two algorithms": {keyFile(t, csk, with(zsk, func(k *DNSSECKey) {
			k.Algorithm = 15
			k.Private = "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: " + strings.Repeat("B", 43) + "=\n"
		})), "more than one algorithm"},
		"the same key twice":  {keyFile(t, csk, with(zsk, func(k *DNSSECKey) { k.Private = csk.Private })), "twice"},
		"seven keys":          {keyFile(t, csk, zsk, zsk, zsk, zsk, zsk, zsk), "1 to 6"},
		"no keys":             {keyFile(t), "1 to 6"},
		"an unknown field":    {`{"keys":[],"engine":"x"}`, "JSON"},
		"a key field unknown": {strings.Replace(keyFile(t, csk), `"flags"`, `"slot":1,"flags"`, 1), "JSON"},
		"too large a file":    {`{"keys":[` + strings.Repeat(" ", MaxDNSSECKeyFile) + `]}`, "too large"},
	} {
		_, err := ParseDNSSECKeyFile(c.file)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPlannerImportsDNSSECKeysAfterTheZones(t *testing.T) {
	good := DNSSECKey{Flags: 257, Algorithm: 13, Active: true, Published: true, Private: ecKey("A")}
	inputs := ArchiveInputs{Product: "cpanel", Files: map[string]string{
		"cp/alice":                           "DNS=alice.example.test\n",
		"shadow":                             "alice:$6$adiossalt$examplehashedvalue1234567890:19999::::::\n",
		"addons":                             "shop.example.test=public_html/shop\n",
		"dnszones/alice.example.test.db":     "alice.example.test. 3600 IN A 198.51.100.5\n",
		"dnszones/shop.example.test.db":      "shop.example.test. 3600 IN A 198.51.100.5\n",
		"dnssec/alice.example.test.json":     keyFile(t, good),
		"dnssec/shop.example.test.json":      `{"keys":[{"flags":257,"algorithm":13,"active":true,"published":true,"private":"Engine: x"}]}`,
		"dnssec/elsewhere.example.test.json": keyFile(t, good),
	},
		// cPanel's own key files are not read, but named.
		TreePaths: []string{"dnssec_keys/shop.example.test/12345_ksk.key", "dnssec_keys/gone.example.test/1_zsk.key"},
	}
	res, err := BuildDryRunPlan(PlanRequest{Inputs: inputs}, 40010, 100010, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Report.ReadyToExecute || len(res.Report.DNSSECZones) != 1 || res.Report.DNSSECZones[0] != "alice.example.test" {
		t.Fatalf("report: %+v", res.Report)
	}
	warned := strings.Join(res.Report.Warnings, "\n")
	if strings.Contains(warned, "gone.example.test") {
		t.Fatalf("a zone the plan does not restore: %s", warned)
	}
	for _, w := range []string{"DNSSEC keys of shop.example.test cannot be used", "DNSSEC keys for elsewhere.example.test but not its DNS zone", "alice.example.test will be signed", "cPanel's DNSSEC keys for shop.example.test, which are not read"} {
		if !strings.Contains(warned, w) {
			t.Errorf("no warning %q in %s", w, warned)
		}
	}
	// The report never shows key material.
	if rep, _ := json.Marshal(res.Report); strings.Contains(string(rep), strings.Repeat("A", 43)) {
		t.Fatal("a private key in the report")
	}
	var actions []string
	var keysAt, lastZone = -1, -1
	for i, raw := range res.Operations {
		var op struct {
			Action, Domain string
			Keys           []map[string]any
			Generation     int64
		}
		_ = json.Unmarshal(raw, &op)
		actions = append(actions, op.Action)
		switch op.Action {
		case "configure-dns-zone":
			lastZone = i
		case "import-dnssec-keys":
			if keysAt >= 0 || op.Domain != "alice.example.test" || len(op.Keys) != 1 || op.Keys[0]["Private"] != good.Private || op.Keys[0]["Flags"] != float64(257) {
				t.Fatalf("the key step: %s", raw)
			}
			keysAt = i
		}
	}
	if keysAt < 0 || keysAt < lastZone {
		t.Fatalf("the keys must come after the zones: %v", actions)
	}
}
