package migration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

// DNSSEC keys a backup brings, in the restore planner's dnssec/<domain>.json
// and an AdiosPanel backup's dns/<domain>.dnssec.json. They are checked as
// the agent checks them (crates/adios-agent-core/src/dnssec.rs), so a plan
// never stops at keys the planner let through.

// DNSSECKey is one key: flags 257 (with the SEP bit) or 256, its
// algorithm, whether it signs and whether it is in the DNSKEY records, and
// the private key in BIND's format, as `pdnsutil export-zone-key` writes it.
type DNSSECKey struct {
	Flags     int    `json:"flags"`
	Algorithm int    `json:"algorithm"`
	Active    bool   `json:"active"`
	Published bool   `json:"published"`
	Private   string `json:"private"`
}

// DNSSECKeyFile holds one zone's keys.
type DNSSECKeyFile struct {
	Keys []DNSSECKey `json:"keys"`
}

// MaxDNSSECKeyFile bounds a key file: six keys of at most 8 KiB each.
const MaxDNSSECKeyFile = 64 << 10

const maxDNSSECKeys = 6

var dnssecAlgorithms = map[int]bool{8: true, 10: true, 13: true, 14: true, 15: true, 16: true}

var rsaFields = []string{"Modulus", "PublicExponent", "PrivateExponent", "Prime1", "Prime2", "Exponent1", "Exponent2", "Coefficient"}

// ParseDNSSECKeyFile reads and checks one zone's key file.
func ParseDNSSECKeyFile(raw string) ([]DNSSECKey, error) {
	if len(raw) > MaxDNSSECKeyFile {
		return nil, errors.New("the key file is too large")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var f DNSSECKeyFile
	if err := dec.Decode(&f); err != nil {
		return nil, errors.New("the key file is not valid JSON")
	}
	if err := CheckDNSSECKeys(f.Keys); err != nil {
		return nil, err
	}
	return f.Keys, nil
}

// AgentKeys turns checked keys into the agent's form.
func AgentKeys(keys []DNSSECKey) []agentclient.DnssecKeyMaterial {
	out := make([]agentclient.DnssecKeyMaterial, 0, len(keys))
	for _, k := range keys {
		out = append(out, agentclient.DnssecKeyMaterial{Flags: k.Flags, Algorithm: k.Algorithm, Active: k.Active, Published: k.Published, Private: k.Private})
	}
	return out
}

// CheckDNSSECKeys reports why keys cannot sign a zone: 1 to 6 keys of the
// algorithms used here, valid key files, an active key with the SEP flag,
// one algorithm among the active keys, no active key left out of the
// DNSKEY records, and no key twice.
func CheckDNSSECKeys(keys []DNSSECKey) error {
	if len(keys) == 0 || len(keys) > maxDNSSECKeys {
		return fmt.Errorf("a zone brings 1 to %d DNSSEC keys", maxDNSSECKeys)
	}
	seen := map[string]bool{}
	sepActive, activeAlg := false, 0
	for _, k := range keys {
		if k.Flags != 256 && k.Flags != 257 {
			return fmt.Errorf("DNSSEC key flags %d are not used here", k.Flags)
		}
		if err := checkPrivateKey(k.Private, k.Algorithm); err != nil {
			return err
		}
		if k.Active && !k.Published {
			return errors.New("an active DNSSEC key must be published")
		}
		id := keyIdentity(k.Private)
		if seen[id] {
			return errors.New("the same DNSSEC key is there twice")
		}
		seen[id] = true
		if k.Active {
			sepActive = sepActive || k.Flags == 257
			if activeAlg != 0 && activeAlg != k.Algorithm {
				return errors.New("the active DNSSEC keys use more than one algorithm")
			}
			activeAlg = k.Algorithm
		}
	}
	if !sepActive {
		return errors.New("no DNSSEC key with the SEP flag is active")
	}
	return nil
}

func keyIdentity(text string) string {
	for _, l := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(l, "Modulus: "); ok {
			return v
		}
		if v, ok := strings.CutPrefix(l, "PrivateKey: "); ok {
			return v
		}
	}
	return ""
}

// base64Len is the decoded length of standard, padded base64, or -1.
func base64Len(s string) int {
	if s == "" || len(s)%4 != 0 {
		return -1
	}
	body := strings.TrimRight(s, "=")
	pad := len(s) - len(body)
	if pad > 2 {
		return -1
	}
	for _, c := range body {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return -1
		}
	}
	return len(s)/4*3 - pad
}

// checkPrivateKey checks a key file in BIND's format (v1.2 or v1.3): only
// the fields of its algorithm, each once, in base64 of the right size.
// Fields that make PowerDNS use an HSM (Engine, Slot, PIN, Label) are
// refused, as is anything else.
func checkPrivateKey(text string, alg int) error {
	if len(text) > 8192 {
		return errors.New("the key file is too large")
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; c != '\n' && (c < 0x20 || c > 0x7e) {
			return errors.New("the key file holds characters key files do not")
		}
	}
	if !dnssecAlgorithms[alg] {
		return fmt.Errorf("keys of algorithm %d are not used here", alg)
	}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 || (lines[0] != "Private-key-format: v1.2" && lines[0] != "Private-key-format: v1.3") {
		return errors.New("the key file does not start with Private-key-format: v1.2 or v1.3")
	}
	wanted := []string{"PrivateKey"}
	if alg <= 10 {
		wanted = rsaFields
	}
	seen := map[string]bool{}
	algSeen := false
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ": ")
		if !ok {
			return errors.New("the key file has a line without a field name")
		}
		if name == "Algorithm" {
			num, label, _ := strings.Cut(value, " ")
			n, err := strconv.Atoi(num)
			labelOK := label == ""
			if inner, ok := strings.CutPrefix(label, "("); ok {
				if inner, ok = strings.CutSuffix(inner, ")"); ok && inner != "" {
					labelOK = strings.Trim(inner, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789?") == ""
				}
			}
			if algSeen || err != nil || n != alg || !labelOK {
				return errors.New("the key file's algorithm is not the key's")
			}
			algSeen = true
			continue
		}
		known := false
		for _, w := range wanted {
			known = known || w == name
		}
		if !known {
			return fmt.Errorf("the key file has a field keys of algorithm %d do not: %.40q", alg, name)
		}
		if seen[name] {
			return fmt.Errorf("the key file has %s twice", name)
		}
		n := base64Len(value)
		if n < 0 {
			return fmt.Errorf("%s is not base64", name)
		}
		var sizeOK bool
		switch {
		case alg == 13 || alg == 15:
			sizeOK = n == 32
		case alg == 14:
			sizeOK = n == 48
		case alg == 16:
			sizeOK = n == 57
		case name == "Modulus":
			sizeOK = n >= 128 && n <= 512
		case name == "PublicExponent":
			sizeOK = n >= 1 && n <= 8
		default:
			sizeOK = n <= 512
		}
		if !sizeOK {
			return fmt.Errorf("%s has the wrong size for algorithm %d", name, alg)
		}
		seen[name] = true
	}
	if !algSeen || len(seen) != len(wanted) {
		return errors.New("the key file is incomplete")
	}
	return nil
}
