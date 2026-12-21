package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

type idRange struct{ first, last int64 }
type ranges struct{ uid, project idRange }
type identity struct {
	Owner   string `json:"owner"`
	Account string `json:"account"`
	UID     int64  `json:"uid"`
	Project int64  `json:"project"`
}

func parseRange(s string, max int64) (idRange, error) {
	left, right, ok := strings.Cut(s, "-")
	first, err1 := strconv.ParseUint(left, 10, 32)
	last, err2 := strconv.ParseUint(right, 10, 32)
	if !ok || err1 != nil || err2 != nil || first == 0 || last < first || last > uint64(max) {
		return idRange{}, fmt.Errorf("expected inclusive start-end between 1 and %d", max)
	}
	return idRange{int64(first), int64(last)}, nil
}

func initRegistry(ctx context.Context, db *sql.DB, config ranges) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `
	CREATE TABLE IF NOT EXISTS ranges (
		singleton INTEGER PRIMARY KEY CHECK(singleton=1),
		uid_first INTEGER NOT NULL, uid_last INTEGER NOT NULL,
		project_first INTEGER NOT NULL, project_last INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS identities (
		account TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL,
		uid INTEGER UNIQUE NOT NULL, project INTEGER UNIQUE NOT NULL
	);`)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, retiredSchema); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO ranges VALUES(1,?,?,?,?) ON CONFLICT(singleton) DO NOTHING", config.uid.first, config.uid.last, config.project.first, config.project.last)
	if err != nil {
		return err
	}
	var persisted ranges
	err = tx.QueryRowContext(ctx, "SELECT uid_first,uid_last,project_first,project_last FROM ranges WHERE singleton=1").Scan(&persisted.uid.first, &persisted.uid.last, &persisted.project.first, &persisted.project.last)
	if err != nil {
		return err
	}
	if persisted != config {
		return errors.New("registry already initialized with different ranges")
	}
	return tx.Commit()
}

var validName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func getIdentity(ctx context.Context, db *sql.DB, owner, account string, reserve bool) (identity, error) {
	if !validName.MatchString(owner) || !validName.MatchString(account) {
		return identity{}, errors.New("invalid owner or account name")
	}
	result := identity{Owner: owner, Account: account}
	if !reserve {
		err := db.QueryRowContext(ctx, "SELECT uid,project FROM identities WHERE owner=? AND account=?", owner, account).Scan(&result.UID, &result.Project)
		return result, err
	}
	// _txlock=immediate serializes allocation across processes before either
	// reads the last assigned IDs. Both IDs are committed in the same row.
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return identity{}, err
	}
	defer tx.Rollback()
	var existingOwner string
	err = tx.QueryRowContext(ctx, "SELECT owner,uid,project FROM identities WHERE account=?", account).Scan(&existingOwner, &result.UID, &result.Project)
	if err == nil {
		if existingOwner != owner {
			return identity{}, errors.New("account name already reserved by another owner")
		}
		return result, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return identity{}, err
	}
	// A registry made before deleted accounts' IDs were kept apart.
	if _, err = tx.ExecContext(ctx, retiredSchema); err != nil {
		return identity{}, err
	}
	var lastUID, lastProject int64
	err = tx.QueryRowContext(ctx, nextIdentitySQL).Scan(&result.UID, &lastUID, &result.Project, &lastProject)
	if err != nil {
		return identity{}, err
	}
	if result.UID > lastUID || result.Project > lastProject {
		return identity{}, errors.New("tenant identity range exhausted")
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO identities(account,owner,uid,project) VALUES(?,?,?,?)", account, owner, result.UID, result.Project)
	if err != nil {
		return identity{}, err
	}
	return result, tx.Commit()
}

// The same SQL as agentclient.RetiredIdentitySchema and NextIdentitySQL
// (a test checks): IDs of deleted accounts are never given out again.
const retiredSchema = `CREATE TABLE IF NOT EXISTS retired_identities (
	account TEXT NOT NULL, owner TEXT NOT NULL,
	uid INTEGER UNIQUE NOT NULL, project INTEGER UNIQUE NOT NULL
)`

const nextIdentitySQL = `SELECT
	COALESCE((SELECT MAX(uid) FROM (SELECT uid FROM identities UNION ALL SELECT uid FROM retired_identities))+1, uid_first), uid_last,
	COALESCE((SELECT MAX(project) FROM (SELECT project FROM identities UNION ALL SELECT project FROM retired_identities))+1, project_first), project_last
	FROM ranges WHERE singleton=1`

// retireIdentity frees the name of a deleted account: its IDs stay taken in
// retired_identities, and the next account of that name gets new ones. It
// returns the retired pair.
func retireIdentity(ctx context.Context, db *sql.DB, owner, account string) (identity, error) {
	if !validName.MatchString(owner) || !validName.MatchString(account) {
		return identity{}, errors.New("invalid owner or account name")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return identity{}, err
	}
	defer tx.Rollback()
	result := identity{Owner: owner, Account: account}
	var existingOwner string
	err = tx.QueryRowContext(ctx, "SELECT owner,uid,project FROM identities WHERE account=?", account).Scan(&existingOwner, &result.UID, &result.Project)
	if errors.Is(err, sql.ErrNoRows) {
		return identity{}, errors.New("no IDs are reserved for this account name")
	}
	if err != nil {
		return identity{}, err
	}
	if existingOwner != owner {
		return identity{}, errors.New("account name reserved by another owner")
	}
	if _, err = tx.ExecContext(ctx, retiredSchema); err != nil {
		return identity{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO retired_identities(account,owner,uid,project) VALUES(?,?,?,?)", account, owner, result.UID, result.Project); err != nil {
		return identity{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM identities WHERE account=?", account); err != nil {
		return identity{}, err
	}
	return result, tx.Commit()
}

// Linux reserves (uid_t)-1. The existing quota agent accepts positive signed
// 32-bit project IDs.
const maxUID = math.MaxUint32 - 1
const maxProject = math.MaxInt32
