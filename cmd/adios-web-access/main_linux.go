// adios-web-access controls the customer nginx ingress for one project.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"golang.org/x/sys/unix"
)

var safePath = regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`)

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected suspend, resume, status or nginx")
	}
	action := args[0]
	if action != "nginx" && action != "status" && action != "suspend" && action != "resume" {
		return errors.New("unknown web access operation")
	}
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	state := flags.String("state", "/var/lib/adios-web-access", "panel-owned web access directory")
	project := flags.Uint64("project", 0, "immutable tenant project ID")
	var generation uint64
	if action == "suspend" || action == "resume" {
		flags.Uint64Var(&generation, "generation", 0, "positive per-project generation")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || !safePath.MatchString(*state) || *state == "/" || filepath.Clean(*state) != *state || *project == 0 || *project > 2147483647 {
		return errors.New("a clean absolute state path and valid tenant project ID are required")
	}
	path := filepath.Join(*state, strconv.FormatUint(*project, 10))
	if action == "nginx" {
		_, err := fmt.Fprintf(out, "open_file_cache off;\nif (!-x %s) { return 403; }\n", path)
		return err
	}
	if action == "status" {
		record, err := readRecord(path)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(record)
	}
	if generation == 0 {
		return errors.New("positive generation required")
	}
	return change(*state, path, generation, action == "resume")
}

type record struct {
	Generation uint64 `json:"generation"`
	Enabled    bool   `json:"enabled"`
}

func readRecord(path string) (record, error) {
	old, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return record{}, nil
	}
	if err != nil {
		return record{}, err
	}
	defer old.Close()
	stat, err := old.Stat()
	if err != nil {
		return record{}, err
	}
	mode := stat.Mode().Perm()
	if !stat.Mode().IsRegular() || (mode != 0600 && mode != 0711) {
		return record{}, errors.New("invalid web access record")
	}
	data, err := io.ReadAll(io.LimitReader(old, 21))
	if err != nil {
		return record{}, err
	}
	generation, err := strconv.ParseUint(string(data), 10, 64)
	if err != nil || generation == 0 {
		return record{}, errors.New("invalid stored generation")
	}
	return record{generation, mode == 0711}, nil
}

func change(dir, path string, generation uint64, enabled bool) error {
	lock, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	var info unix.Stat_t
	if err = unix.Fstat(int(lock.Fd()), &info); err != nil {
		return err
	}
	if info.Uid != uint32(os.Geteuid()) || info.Mode&0022 != 0 || info.Mode&0001 == 0 {
		return errors.New("state directory must be owned by the operator, traversable by nginx and writable only by its owner")
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	// One inode stores both generation and decision. nginx tests its executable
	// mode via stat. Neither nginx nor the CLI ever executes the record.
	prev, err := readRecord(path)
	if err != nil {
		return err
	}
	if prev.Generation > generation || (prev.Generation == generation && prev.Enabled != enabled) {
		return errors.New("stale or conflicting web access generation")
	}
	if prev.Generation == generation {
		return lock.Sync()
	}
	tmp, err := os.CreateTemp(dir, ".web-access-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err = fmt.Fprint(tmp, generation); err != nil {
		return err
	}
	mode := os.FileMode(0600)
	if enabled {
		mode = 0711
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return lock.Sync()
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
