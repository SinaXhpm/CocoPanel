package agentclient

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"

	_ "modernc.org/sqlite"
)

// Same rule as the agent's validate_account_name: no hyphens, because systemd
// reads a hyphen in a slice name as nesting (foo-bar would sit inside foo).
var validRegistryName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)

// ReserveIdentity opens adios-account-id's private registry (`identities.sqlite3`) and
// transactionally looks up or reserves an immutable `(UID, Project)` pair for `account`.
func ReserveIdentity(ctx context.Context, identityDir, owner, account string) (uid, project uint32, err error) {
	if !filepath.IsAbs(identityDir) || identityDir != filepath.Clean(identityDir) {
		return 0, 0, errors.New("identity state directory must be a clean absolute path")
	}
	if !validRegistryName.MatchString(account) || owner == "" {
		return 0, 0, errors.New("invalid owner or tenant account name")
	}
	info, err := os.Lstat(identityDir)
	if err != nil {
		return 0, 0, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return 0, 0, errors.New("identity registry directory must be private (0700)")
	}

	dbPath := filepath.Join(identityDir, "identities.sqlite3")
	if filepath.VolumeName(dbPath) != "" {
		dbPath = "/" + filepath.ToSlash(dbPath)
	}
	dsn := url.URL{Scheme: "file", Path: dbPath}
	q := dsn.Query()
	q.Set("mode", "rw")
	q.Set("_txlock", "immediate")
	q.Add("_pragma", "busy_timeout(10000)")
	q.Add("_pragma", "synchronous(FULL)")
	dsn.RawQuery = q.Encode()

	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()

	var existingOwner string
	var gotUID, gotProject int64
	err = tx.QueryRowContext(ctx, "SELECT owner,uid,project FROM identities WHERE account=?", account).Scan(&existingOwner, &gotUID, &gotProject)
	if err == nil {
		if existingOwner != owner {
			return 0, 0, errors.New("account name already reserved by another owner")
		}
		return uint32(gotUID), uint32(gotProject), tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, 0, err
	}

	var maxUID, maxProject int64
	err = tx.QueryRowContext(ctx, `SELECT
		COALESCE((SELECT MAX(uid)+1 FROM identities),uid_first), uid_last,
		COALESCE((SELECT MAX(project)+1 FROM identities),project_first), project_last
		FROM ranges WHERE singleton=1`).Scan(&gotUID, &maxUID, &gotProject, &maxProject)
	if err != nil {
		return 0, 0, err
	}
	if gotUID > maxUID || gotProject > maxProject {
		return 0, 0, errors.New("tenant identity range exhausted")
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO identities(account,owner,uid,project) VALUES(?,?,?,?)", account, owner, gotUID, gotProject); err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return uint32(gotUID), uint32(gotProject), nil
}
