// coco-account-id reserves persistent tenant identifiers on a panel host.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
)

func run(ctx context.Context, args []string, out io.Writer) error {
	const actions = "expected init, reserve, lookup, preflight or retire"
	if len(args) == 0 {
		return errors.New(actions)
	}
	action := args[0]
	f := flag.NewFlagSet(action, flag.ContinueOnError)
	state := f.String("state", "/var/lib/coco-account-id", "private operator-owned state directory")
	var uidRange, projectRange, owner, account string
	switch action {
	case "init":
		f.StringVar(&uidRange, "uid-range", "", "dedicated Linux UID range (inclusive start-end)")
		f.StringVar(&projectRange, "project-range", "", "dedicated filesystem project range (inclusive start-end)")
	case "reserve", "lookup", "preflight", "retire":
		f.StringVar(&owner, "owner", "", "reseller or panel owner")
		f.StringVar(&account, "account", "", "globally unique tenant account name")
	default:
		return errors.New(actions)
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 || !filepath.IsAbs(*state) || *state != filepath.Clean(*state) {
		return errors.New("expected named options and a clean absolute state directory")
	}
	var config ranges
	if action == "init" {
		var err error
		config.uid, err = parseRange(uidRange, maxUID)
		if err != nil {
			return fmt.Errorf("uid range: %w", err)
		}
		config.project, err = parseRange(projectRange, maxProject)
		if err != nil {
			return fmt.Errorf("project range: %w", err)
		}
	}
	if err := checkState(*state, action == "init"); err != nil {
		return err
	}
	dsn := url.URL{Scheme: "file", Path: filepath.Join(*state, "identities.sqlite3")}
	options := dsn.Query()
	mode := "rw"
	if action == "init" {
		mode = "rwc"
	}
	if action == "lookup" || action == "preflight" {
		mode = "ro"
	}
	options.Set("mode", mode)
	options.Set("_txlock", "immediate")
	options.Add("_pragma", "busy_timeout(10000)")
	options.Add("_pragma", "synchronous(FULL)")
	dsn.RawQuery = options.Encode()
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return err
	}
	defer db.Close()
	if action == "init" {
		return initRegistry(ctx, db, config)
	}
	if action == "retire" {
		id, err := retireIdentity(ctx, db, owner, account)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(id)
	}
	id, err := getIdentity(ctx, db, owner, account, action == "reserve")
	if err != nil {
		return err
	}
	if action == "preflight" {
		if err := preflight(ctx, id, "/etc", lookupNSS); err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(id)
}

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
