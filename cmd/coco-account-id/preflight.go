package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func lookupNSS(ctx context.Context, database, key string) (bool, error) {
	cmd := exec.CommandContext(ctx, "/usr/bin/getent", database, key)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exit *exec.ExitError
	if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() == 2 && diagnostic.Len() == 0 {
		return false, nil
	}
	return false, fmt.Errorf("NSS %s lookup failed: %w", database, err)
}

// A getent miss alone cannot distinguish every unavailable NSS backend from a
// missing entry. Only confirm availability when the complete backing stores
// can also be inspected. This supports local Debian files-backed accounts.
func checkSources(config []byte) error {
	found := map[string]bool{}
	for _, line := range strings.Split(string(config), "\n") {
		line, _, _ = strings.Cut(line, "#")
		name, sources, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if name != "passwd" && name != "group" {
			continue
		}
		if !ok || found[name] || strings.TrimSpace(sources) != "files" {
			return fmt.Errorf("cannot verify availability for %s NSS configuration", name)
		}
		found[name] = true
	}
	if !found["passwd"] || !found["group"] {
		return errors.New("missing passwd or group NSS configuration")
	}
	return nil
}

func checkLocal(id identity, database string, data []byte) (string, error) {
	fields := 4
	var knownID string
	if database == "passwd" {
		fields = 7
	}
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		row := strings.Split(line, ":")
		if len(row) != fields || row[0] == "" {
			return "", fmt.Errorf("invalid %s record on line %d", database, i+1)
		}
		number, err := strconv.ParseUint(row[2], 10, 32)
		if err != nil {
			return "", fmt.Errorf("invalid %s ID on line %d", database, i+1)
		}
		if knownID == "" {
			knownID = strconv.FormatUint(number, 10)
		}
		if row[0] == id.Account || int64(number) == id.UID {
			return "", fmt.Errorf("reserved name or ID already in %s", database)
		}
		if database == "passwd" {
			gid, err := strconv.ParseUint(row[3], 10, 32)
			if err != nil {
				return "", fmt.Errorf("invalid primary GID on passwd line %d", i+1)
			}
			if int64(gid) == id.UID {
				return "", errors.New("proposed group ID is already a user's primary GID")
			}
		} else {
			for _, member := range strings.Split(row[3], ",") {
				if member == id.Account {
					return "", errors.New("reserved login already appears in a group membership")
				}
			}
		}
	}
	if knownID == "" {
		return "", fmt.Errorf("cannot verify empty %s database", database)
	}
	return knownID, nil
}

func preflight(ctx context.Context, id identity, etc string, lookup func(context.Context, string, string) (bool, error)) error {
	// Debian user-private groups share the login name and use a 32-byte name limit.
	if !validName.MatchString(id.Account) || len(id.Account) > 32 || strings.Trim(id.Account, "0123456789") == "" {
		return errors.New("reserved account is unsuitable for a Linux login and matching private group")
	}
	// The agent refuses hyphens and dots: systemd reads a hyphen in a slice
	// name as nesting, which would put this account inside another's limits.
	if strings.ContainsAny(id.Account, "-.") {
		return errors.New("account names may only contain letters, digits and underscores")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	config, err := os.ReadFile(filepath.Join(etc, "nsswitch.conf"))
	if err != nil {
		return err
	}
	if err = checkSources(config); err != nil {
		return err
	}
	for _, db := range []string{"passwd", "group"} {
		data, err := os.ReadFile(filepath.Join(etc, db))
		if err != nil {
			return err
		}
		knownID, err := checkLocal(id, db, data)
		if err != nil {
			return err
		}
		healthy, err := lookup(ctx, db, knownID)
		if err != nil {
			return err
		}
		if !healthy {
			return fmt.Errorf("NSS %s failed to resolve known ID %s", db, knownID)
		}
		for _, key := range []string{id.Account, strconv.FormatInt(id.UID, 10)} {
			exists, err := lookup(ctx, db, key)
			if err != nil {
				return err
			}
			if exists {
				return fmt.Errorf("NSS %s identity %s already exists", db, key)
			}
		}
	}
	return nil
}
