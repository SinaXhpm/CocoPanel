package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreflight(t *testing.T) {
	const nss = "passwd: files\ngroup: files\n"
	const passwd = "root:x:0:0:root:/root:/bin/sh\n"
	const group = "root:x:0:\n"
	for _, tt := range []struct {
		name, account, nss, passwd, group, failure string
	}{
		{"unused", "tenant", nss, passwd, group, ""},
		{"numeric", "01234", nss, passwd, group, "unsuitable"},
		{"hyphen", "foo-bar", nss, passwd, group, "letters, digits and underscores"},
		{"too-long", strings.Repeat("x", 33), nss, passwd, group, "unsuitable"},
		{"external-source", "tenant", "passwd: files ldap\ngroup: files", passwd, group, "cannot verify"},
		{"user-name", "root", nss, passwd, group, "already in passwd"},
		{"uid", "tenant", nss, passwd + "other:x:42000:500::/:/bin/false\n", group, "already in passwd"},
		{"existing-primary-group", "tenant", nss, passwd + "other:x:900:42000::/:/bin/false\n", group, "primary GID"},
		{"group-name", "tenant", nss, passwd, group + "tenant:x:900:\n", "already in group"},
		{"group-id", "tenant", nss, passwd, group + "other:x:42000:\n", "already in group"},
		{"stale-membership", "tenant", nss, passwd, group + "sudo:x:27:tenant\n", "group membership"},
		{"bad-db", "tenant", nss, "broken", group, "invalid passwd"},
		{"no-group-file", "tenant", nss, passwd, "", "group"},
		{"lookup-error", "tenant", nss, passwd, group, "lookup error"},
		{"failed-control", "tenant", nss, passwd, group, "failed to resolve known"},
		{"positive-nss", "tenant", nss, passwd, group, "already exists"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			etc := t.TempDir()
			for path, body := range map[string]string{"nsswitch.conf": tt.nss, "passwd": tt.passwd, "group": tt.group} {
				if body != "" {
					if err := os.WriteFile(filepath.Join(etc, path), []byte(body), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			queries := []string{}
			lookup := func(_ context.Context, db, key string) (bool, error) {
				queries = append(queries, db+"/"+key)
				if tt.name == "lookup-error" && db == "group" && key == "42000" {
					return false, errors.New("lookup error")
				}
				if tt.name == "failed-control" {
					return false, nil
				}
				return key == "0" || (tt.name == "positive-nss" && key == "tenant"), nil
			}
			err := preflight(context.Background(), identity{Account: tt.account, UID: 42000}, etc, lookup)
			if tt.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tt.failure) {
					t.Fatalf("expected %q, got %v", tt.failure, err)
				}
			} else if err != nil || strings.Join(queries, ",") != "passwd/0,passwd/tenant,passwd/42000,group/0,group/tenant,group/42000" {
				t.Fatal(err, queries)
			}
		})
	}
}
