package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCLI(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ledger")
	var output bytes.Buffer
	do := func(action string, opts ...string) error {
		output.Reset()
		return run(ctx, append([]string{action, "-state", path}, opts...), &output)
	}
	account := []string{"-owner", "seller", "-account", "alice"}
	if err := do("reserve", account...); err == nil {
		t.Fatal("allocated without configuration")
	}
	if err := do("init", "-uid-range", "1000-1000", "-project-range", "0-100"); err == nil {
		t.Fatal("accepted project zero")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid configuration modified state")
	}
	if err := do("init", "-uid-range", "40000-40100", "-project-range", "700-800"); err != nil {
		t.Fatal(err)
	}
	if err := do("reserve", account...); err != nil {
		t.Fatal(err)
	}
	const expected = "{\"owner\":\"seller\",\"account\":\"alice\",\"uid\":40000,\"project\":700}\n"
	if output.String() != expected {
		t.Fatal(output.String())
	}
	if err := do("lookup", account...); err != nil || output.String() != expected {
		t.Fatal(output.String(), err)
	}
}

// This opt-in check uses the real passwd, group and NSS configuration of the Debian lab.
func TestDebianNSSPreflight(t *testing.T) {
	if os.Getenv("ADIOS_PREFLIGHT_LIVE") != "1" {
		t.Skip("requires disposable Debian host with files-backed NSS")
	}
	ctx := context.Background()
	state := filepath.Join(t.TempDir(), "registry")
	var output bytes.Buffer
	do := func(action string, opts ...string) error {
		output.Reset()
		return run(ctx, append([]string{action, "-state", state}, opts...), &output)
	}
	if err := do("init", "-uid-range", "41000-41001", "-project-range", "710-711"); err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"adios-preflight-check", "root"} {
		opts := []string{"-owner", "seller", "-account", account}
		if err := do("reserve", opts...); err != nil {
			t.Fatal(err)
		}
		saved := output.String()
		err := do("preflight", opts...)
		if account == "root" {
			if err == nil || output.Len() != 0 {
				t.Fatal("existing root login passed preflight")
			}
		} else if err != nil || saved != output.String() {
			t.Fatal(err, output.String())
		}
		if err := do("lookup", opts...); err != nil || saved != output.String() {
			t.Fatal("preflight changed registry", err)
		}
	}
}
