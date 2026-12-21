package agentclient

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A registry as coco-account-id made it before deleted accounts' IDs were
// kept apart: no retired_identities table yet.
func oldRegistry(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "identities.sqlite3")
	if filepath.VolumeName(path) != "" {
		path = "/" + filepath.ToSlash(path)
	}
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: path}).String())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`
	CREATE TABLE ranges (
		singleton INTEGER PRIMARY KEY CHECK(singleton=1),
		uid_first INTEGER NOT NULL, uid_last INTEGER NOT NULL,
		project_first INTEGER NOT NULL, project_last INTEGER NOT NULL
	);
	CREATE TABLE identities (
		account TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL,
		uid INTEGER UNIQUE NOT NULL, project INTEGER UNIQUE NOT NULL
	);
	INSERT INTO ranges VALUES(1,40000,40009,100000,100009);`); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRetiredNamesGetNewIdentities(t *testing.T) {
	ctx := context.Background()
	dir := oldRegistry(t)
	reserve := func(owner, account string) string {
		t.Helper()
		uid, project, err := ReserveIdentity(ctx, dir, owner, account)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprint(uid, project)
	}
	if got := reserve("seller", "alice"); got != "40000 100000" {
		t.Fatal(got)
	}
	if got := reserve("seller", "bob"); got != "40001 100001" {
		t.Fatal(got)
	}
	if err := RetireIdentity(ctx, dir, "other", "bob"); err == nil {
		t.Fatal("another owner retired bob")
	}
	// bob held the highest IDs: they must not come back.
	for range 2 {
		if err := RetireIdentity(ctx, dir, "seller", "bob"); err != nil {
			t.Fatal(err)
		}
	}
	if err := RetireIdentity(ctx, dir, "seller", "nobody"); err != nil {
		t.Fatal(err)
	}
	if got := reserve("other", "bob"); got != "40002 100002" {
		t.Fatal(got)
	}
	if got := reserve("seller", "alice"); got != "40000 100000" {
		t.Fatal("alice kept her IDs:", got)
	}
	if err := RetireIdentity(ctx, dir, "seller", "Bad-name"); err == nil {
		t.Fatal("bad name accepted")
	}
}

func TestRetiredIdentityAnswer(t *testing.T) {
	if !IsRetiredIdentity(fmt.Errorf("create: %w", &Rejected{Reason: RetiredIdentity})) {
		t.Fatal("not recognized")
	}
	if IsRetiredIdentity(&Rejected{Reason: "account already exists"}) || IsRetiredIdentity(nil) {
		t.Fatal("recognized another answer")
	}
	src, err := os.ReadFile(filepath.Join("..", "..", "crates", "coco-agent-core", "src", "state.rs"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `pub const RETIRED_IDENTITY: &str =`) || !strings.Contains(string(src), `"`+RetiredIdentity+`"`) {
		t.Fatal("RetiredIdentity differs from the agent's RETIRED_IDENTITY in crates/coco-agent-core/src/state.rs")
	}
}
