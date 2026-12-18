package acctbackup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func readAs(t *testing.T, archive []byte, account string) *ReadResult {
	t.Helper()
	res, err := Read(bytes.NewReader(archive), ReadOptions{Account: account})
	if err != nil {
		t.Fatalf("read as %s: %v", account, err)
	}
	return res
}

// AdiosPanel's own backups, in every format it writes, check clean for
// their own account, so they restore as before. Restored into another
// account, the databases named after the old one are holds.
func TestRestoreCheckOfOwnBackups(t *testing.T) {
	b, home, dumps := sampleAccount(t)
	for _, p := range []Product{ProductNative, ProductCPanel, ProductDirectAdmin} {
		arc := write(t, p, b, home, dumps)
		c := RestoreCheck(readAs(t, arc, "alice"))
		raw, _ := json.Marshal(c)
		if c.Version != CheckVersion || c.Account != "alice" || c.HoldCount != 0 || !bytes.Contains(raw, []byte(`"holds":[]`)) {
			t.Fatalf("%s: %s", p, raw)
		}
		c = RestoreCheck(readAs(t, arc, "carol"))
		if c.Account != "carol" || c.HoldCount == 0 || c.HoldCount != len(c.Holds) || !has(c.Holds, "alice_wp", "carol_") {
			t.Fatalf("%s restored as carol: %q", p, c.Holds)
		}
	}
}

// Holds come from the archive: the check cleans them like every note,
// bounds how many it lists, and counts them all.
func TestRestoreCheckCleansAndBoundsHolds(t *testing.T) {
	res := &ReadResult{Product: ProductNative, Bundle: Bundle{
		FormatVersion: FormatVersion, Account: "alice", PrimaryDomain: "example.com", PasswordHash: sha512Hash,
		Domains: []Domain{{Name: "example.com", Kind: KindMain, DocrootRel: "public_html"}},
	}}
	for i := range 150 {
		res.Bundle.Holds = append(res.Bundle.Holds, fmt.Sprintf("hold %d\x1b[2J\u202e\r\n%s", i, strings.Repeat("é", 400)))
	}
	c := RestoreCheck(res)
	if c.HoldCount < 150 || len(c.Holds) != maxCheckHolds {
		t.Fatalf("%d holds counted, %d listed", c.HoldCount, len(c.Holds))
	}
	for _, h := range c.Holds {
		if strings.ContainsAny(h, "\x1b\u202e\r\n") || len(h) > 503 || !utf8.ValidString(h) {
			t.Fatalf("hold not cleaned: %d bytes, %q", len(h), h)
		}
	}

	// A backup the planner cannot plan is held, not passed.
	res.Bundle.Holds, res.Bundle.PrimaryDomain = nil, ""
	if c := RestoreCheck(res); c.HoldCount != 1 || !has(c.Holds, "cannot be planned") {
		t.Fatalf("unplannable backup: %q", c.Holds)
	}
}

// The agent refuses restores whose check is older than its own number, so
// the two numbers must move together.
func TestCheckVersionMatchesAgent(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "crates", "adios-agent-core", "src", "account_backup.rs"))
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("pub const CHECK_VERSION: u64 = %d;", CheckVersion)
	if !bytes.Contains(src, []byte(want)) {
		t.Fatalf("crates/adios-agent-core/src/account_backup.rs must declare %q", want)
	}
}
