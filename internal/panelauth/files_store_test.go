package panelauth

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWebDiskLogins(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	pw, err := s.AddWebDisk(ctx, WebDisk{Username: "alice_tv", Account: "alice", Name: "tv", Folder: "videos", ReadOnly: true})
	if err != nil || !regexp.MustCompile(`^([a-z2-7]{5}-){3}[a-z2-7]{5}$`).MatchString(pw) {
		t.Fatalf("password %q, %v", pw, err)
	}
	// As people type it on a television.
	for _, typed := range []string{pw, strings.ToUpper(pw), strings.ReplaceAll(pw, "-", ""), strings.ReplaceAll(pw, "-", " ")} {
		if d, ok := s.CheckWebDisk(ctx, "alice_tv", typed); !ok || d.Account != "alice" || d.Folder != "videos" || !d.ReadOnly {
			t.Fatalf("%q: %v %v", typed, d, ok)
		}
	}
	for _, c := range [][2]string{{"alice_tv", ""}, {"alice_tv", pw[:22]}, {"alice_tv", pw + "a"}, {"alice", pw}, {"", pw}, {"' OR 1=1 --", pw}} {
		if _, ok := s.CheckWebDisk(ctx, c[0], c[1]); ok {
			t.Fatalf("%q got in with %q", c[0], c[1])
		}
	}
	if _, err := s.AddWebDisk(ctx, WebDisk{Username: "alice_tv", Account: "bob", Name: "tv"}); err == nil {
		t.Fatal("a login name twice")
	}
	// Nothing of another account's can be changed or deleted.
	if s.SetWebDisk(ctx, "bob", "alice_tv", "", false) == nil || s.DeleteWebDisk(ctx, "bob", "alice_tv") == nil {
		t.Fatal("bob changed alice's login")
	}
	if _, err := s.NewWebDiskPassword(ctx, "bob", "alice_tv"); err == nil {
		t.Fatal("bob changed alice's password")
	}
	if _, ok := s.CheckWebDisk(ctx, "alice_tv", pw); !ok {
		t.Fatal("the password no longer works")
	}
	_ = s.TouchWebDisk(ctx, "alice_tv", time.Unix(1797552000, 0))
	for i := 1; i < MaxWebDisks; i++ {
		if _, err := s.AddWebDisk(ctx, WebDisk{Username: "alice_" + strconv.Itoa(i), Account: "alice", Name: strconv.Itoa(i)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddWebDisk(ctx, WebDisk{Username: "alice_more", Account: "alice", Name: "more"}); err == nil {
		t.Fatal("more logins than allowed")
	}
	if list, err := s.ListWebDisks(ctx, "alice"); err != nil || len(list) != MaxWebDisks || list[len(list)-1].LastUsed != 1797552000 {
		t.Fatalf("list: %v %v", list, err)
	}
	if err := s.DeleteWebDisk(ctx, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListWebDisks(ctx, "alice"); len(list) != 0 {
		t.Fatalf("left: %v", list)
	}
}

// A login of a backup comes back with its password.
func TestWebDiskLoginsInBackups(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	pw, err := s.AddWebDisk(ctx, WebDisk{Username: "alice_tv", Account: "alice", Name: "tv", Folder: "videos", ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	list, digests, err := s.ExportWebDisks(ctx, "alice")
	if err != nil || len(list) != 1 || len(digests) != 1 || len(digests[0]) != 32 || list[0].Folder != "videos" {
		t.Fatalf("%v %v %v", list, digests, err)
	}
	if err := s.DeleteWebDisk(ctx, "alice", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreWebDisk(ctx, list[0], digests[0]); err != nil {
		t.Fatal(err)
	}
	if d, ok := s.CheckWebDisk(ctx, "alice_tv", pw); !ok || d.Folder != "videos" || !d.ReadOnly {
		t.Fatalf("after the restore: %v %v", d, ok)
	}
	// Restored over a login of the same name, with a new password since.
	if _, err := s.NewWebDiskPassword(ctx, "alice", "alice_tv"); err != nil {
		t.Fatal(err)
	}
	list[0].ReadOnly = false
	if err := s.RestoreWebDisk(ctx, list[0], digests[0]); err != nil {
		t.Fatal(err)
	}
	if d, ok := s.CheckWebDisk(ctx, "alice_tv", pw); !ok || d.ReadOnly {
		t.Fatalf("over the login: %v %v", d, ok)
	}
	theirs := list[0]
	theirs.Account = "bob"
	if err := s.RestoreWebDisk(ctx, theirs, digests[0]); err == nil {
		t.Fatal("bob took alice's login")
	}
	if err := s.RestoreWebDisk(ctx, WebDisk{Username: "alice_x", Account: "alice", Name: "x"}, []byte("short")); err == nil {
		t.Fatal("a broken digest")
	}
	for i := 1; i < MaxWebDisks; i++ {
		if err := s.RestoreWebDisk(ctx, WebDisk{Username: "alice_" + strconv.Itoa(i), Account: "alice", Name: strconv.Itoa(i)}, digests[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RestoreWebDisk(ctx, WebDisk{Username: "alice_more", Account: "alice", Name: "more"}, digests[0]); err == nil {
		t.Fatal("more logins than allowed")
	}
}

func TestMetaWithPrefix(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	for _, k := range []string{"files_trash:alice", "files_trash:bob", "files_trash", "xfiles_trash:carol", "files%trash:dora"} {
		if err := s.SetMeta(ctx, k, "v-"+k); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.MetaWithPrefix(ctx, "files_trash:"); err != nil || len(got) != 2 || got["bob"] != "v-files_trash:bob" {
		t.Fatalf("%v %v", got, err)
	}
}
