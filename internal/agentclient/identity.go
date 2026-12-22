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

// RetiredIdentitySchema keeps the IDs of deleted accounts: never given out
// again, while their names are free. coco-account-id makes the same table.
const RetiredIdentitySchema = `CREATE TABLE IF NOT EXISTS retired_identities (
	account TEXT NOT NULL, owner TEXT NOT NULL,
	uid INTEGER UNIQUE NOT NULL, project INTEGER UNIQUE NOT NULL
)`

// NextIdentitySQL gives the next free pair (above every ID ever given out,
// deleted accounts' included) and the ends of the ranges.
const NextIdentitySQL = `SELECT
	COALESCE((SELECT MAX(uid) FROM (SELECT uid FROM identities UNION ALL SELECT uid FROM retired_identities))+1, uid_first), uid_last,
	COALESCE((SELECT MAX(project) FROM (SELECT project FROM identities UNION ALL SELECT project FROM retired_identities))+1, project_first), project_last
	FROM ranges WHERE singleton=1`

// RetiredIdentity is the agent's answer to a create with the IDs of the
// deleted account of the same name (the agent's RETIRED_IDENTITY).
const RetiredIdentity = "the UID and project ID belong to the deleted account of this name; reserve new ones"

// IsRetiredIdentity reports whether the agent refused a create because its
// IDs are a deleted account's: the registry still had them for the name.
func IsRetiredIdentity(err error) bool {
	var no *Rejected
	return errors.As(err, &no) && no.Reason == RetiredIdentity
}

// openRegistry opens coco-account-id's private registry (`identities.sqlite3`).
func openRegistry(identityDir string) (*sql.DB, error) {
	if !filepath.IsAbs(identityDir) || identityDir != filepath.Clean(identityDir) {
		return nil, errors.New("identity state directory must be a clean absolute path")
	}
	info, err := os.Lstat(identityDir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("identity registry directory must be private (0700)")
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
	return sql.Open("sqlite", dsn.String())
}

// ReserveIdentity opens coco-account-id's private registry (`identities.sqlite3`) and
// transactionally looks up or reserves an immutable `(UID, Project)` pair for `account`.
func ReserveIdentity(ctx context.Context, identityDir, owner, account string) (uid, project uint32, err error) {
	if !validRegistryName.MatchString(account) || owner == "" {
		return 0, 0, errors.New("invalid owner or tenant account name")
	}
	db, err := openRegistry(identityDir)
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
	if _, err = tx.ExecContext(ctx, RetiredIdentitySchema); err != nil {
		return 0, 0, err
	}

	var maxUID, maxProject int64
	err = tx.QueryRowContext(ctx, NextIdentitySQL).Scan(&gotUID, &maxUID, &gotProject, &maxProject)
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

// RetireIdentity frees the name of a deleted account: its IDs move to
// `retired_identities`, so the next account of that name (of any owner) gets
// new ones. A name with nothing reserved is left as it is.
func RetireIdentity(ctx context.Context, identityDir, owner, account string) error {
	if !validRegistryName.MatchString(account) || owner == "" {
		return errors.New("invalid owner or tenant account name")
	}
	db, err := openRegistry(identityDir)
	if err != nil {
		return err
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var existingOwner string
	err = tx.QueryRowContext(ctx, "SELECT owner FROM identities WHERE account=?", account).Scan(&existingOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if existingOwner != owner {
		return errors.New("account name reserved by another owner")
	}
	if _, err = tx.ExecContext(ctx, RetiredIdentitySchema); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO retired_identities(account,owner,uid,project) SELECT account,owner,uid,project FROM identities WHERE account=?", account); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM identities WHERE account=?", account); err != nil {
		return err
	}
	return tx.Commit()
}
