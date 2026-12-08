package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sync"
	"testing"
)

func testDSN(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "identity.sqlite3")
	if filepath.VolumeName(path) != "" {
		path = "/" + filepath.ToSlash(path)
	}
	u := url.URL{Scheme: "file", Path: path}
	return u.String() + "?_pragma=busy_timeout(10000)&_txlock=immediate"
}
func openTestDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestConcurrentReservations(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	db := openTestDB(t, dsn)
	if err := initRegistry(ctx, db, ranges{idRange{40000, 40019}, idRange{200, 219}}); err != nil {
		t.Fatal(err)
	}
	const count = 12
	results := make([]identity, count)
	errs := make([]error, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range results {
		client := openTestDB(t, dsn)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			name := fmt.Sprintf("tenant%d", i/2)
			results[i], errs[i] = getIdentity(ctx, client, "seller", name, true)
		}()
	}
	close(start)
	wg.Wait()
	uids, projects := map[int64]string{}, map[int64]string{}
	for i, id := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if id != results[i^1] {
			t.Fatalf("concurrent retry returned different IDs: %+v", results)
		}
		if prev, ok := uids[id.UID]; ok && prev != id.Account {
			t.Fatal("UID collision")
		}
		if prev, ok := projects[id.Project]; ok && prev != id.Account {
			t.Fatal("project collision")
		}
		uids[id.UID], projects[id.Project] = id.Account, id.Account
	}
	if len(uids) != count/2 || len(projects) != count/2 {
		t.Fatal("missing allocation")
	}
}

func TestOwnershipPersistenceAndExhaustion(t *testing.T) {
	ctx := context.Background()
	dsn := testDSN(t)
	config := ranges{idRange{41000, 41001}, idRange{90, 90}}
	db := openTestDB(t, dsn)
	if err := initRegistry(ctx, db, config); err != nil {
		t.Fatal(err)
	}
	id, err := getIdentity(ctx, db, "first", "alice", true)
	if err != nil || id != (identity{"first", "alice", 41000, 90}) {
		t.Fatalf("first: %+v %v", id, err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openTestDB(t, dsn)
	if err := initRegistry(ctx, db, config); err != nil {
		t.Fatal(err)
	}
	if err := initRegistry(ctx, db, ranges{config.uid, idRange{90, 93}}); err == nil {
		t.Fatal("replaced existing range")
	}
	again, err := getIdentity(ctx, db, "first", "alice", true)
	if err != nil || again != id {
		t.Fatal(again, err)
	}
	if _, err = getIdentity(ctx, db, "another", "alice", true); err == nil {
		t.Fatal("transferred account")
	}
	if _, err = getIdentity(ctx, db, "another", "alice", false); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if _, err = getIdentity(ctx, db, "first", "bob", true); err == nil {
		t.Fatal("overallocated")
	}
	var n int
	if err = db.QueryRow("SELECT count(*) FROM identities").Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}
