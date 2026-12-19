package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func call(t *testing.T, home string, stdin string, args ...string) (map[string]any, error) {
	t.Helper()
	full := append([]string{args[0], "--home", home}, args[1:]...)
	out, err := run(full, strings.NewReader(stdin))
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(out)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m, nil
}

func TestFileOperations(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o600)
	must := func(m map[string]any, err error) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	must(call(t, home, "", "mkdir", "--path", "public_html/img"))
	must(call(t, home, "<?php echo 1;", "write", "--path", "/public_html/index.php"))
	must(call(t, home, base64.StdEncoding.EncodeToString([]byte(" more")), "write", "--path", "public_html/index.php", "--append", "--b64"))
	m := must(call(t, home, "", "read", "--path", "public_html/index.php"))
	if b, _ := base64.StdEncoding.DecodeString(m["content_b64"].(string)); string(b) != "<?php echo 1; more" || m["eof"] != true {
		t.Fatalf("read: %v", m)
	}
	m = must(call(t, home, "", "list", "--path", "public_html"))
	entries := m["entries"].([]any)
	if len(entries) != 2 || entries[0].(map[string]any)["name"] != "img" || entries[1].(map[string]any)["type"] != "file" {
		t.Fatalf("list: %v", entries)
	}
	must(call(t, home, "", "chmod", "--path", "public_html/index.php", "--mode", "0600"))
	if info, _ := os.Stat(filepath.Join(home, "public_html/index.php")); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("chmod: %v", info.Mode())
	}
	if _, err := call(t, home, "", "chmod", "--path", "public_html/index.php", "--mode", "4755"); err == nil {
		t.Fatal("setuid accepted")
	}
	must(call(t, home, "", "rename", "--path", "public_html/index.php", "--to", "public_html/home.php"))

	// ".." never leaves the home: it is cleaned against the home itself.
	if _, err := call(t, home, "", "read", "--path", "../"+filepath.Base(outside)+"/secret"); err == nil {
		t.Fatal("read outside the home")
	}
	// A link the customer planted cannot lead outside either.
	if runtime.GOOS != "windows" {
		os.Symlink(filepath.Join(outside, "secret"), filepath.Join(home, "public_html/link"))
		if _, err := call(t, home, "", "read", "--path", "public_html/link"); err == nil {
			t.Fatal("read through a link out of the home")
		}
		if _, err := call(t, home, "x", "write", "--path", "public_html/link"); err == nil {
			t.Fatal("wrote through a link out of the home")
		}
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "secret")); string(b) != "s" {
		t.Fatal("the outside file changed")
	}
	if _, err := call(t, home, "", "delete", "--path", "/"); err == nil {
		t.Fatal("deleted the home")
	}
	if _, err := call(t, home, strings.Repeat("x", writeChunk+1), "write", "--path", "big"); err == nil {
		t.Fatal("a write over 256 KiB")
	}

	// Archives: zip slip lands inside, links are never made.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for _, n := range []string{"site/a.txt", "../../escape.txt", "/abs.txt"} {
		w, _ := zw.Create(n)
		w.Write([]byte(n))
	}
	zw.Close()
	os.WriteFile(filepath.Join(home, "up.zip"), zb.Bytes(), 0o644)
	m = must(call(t, home, "", "extract", "--path", "up.zip", "--to", "unpacked"))
	if m["files"] != float64(3) {
		t.Fatalf("extract: %v", m)
	}
	for _, p := range []string{"unpacked/site/a.txt", "unpacked/escape.txt", "unpacked/abs.txt"} {
		if _, err := os.Stat(filepath.Join(home, p)); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(home), "escape.txt")); err == nil {
		t.Fatal("zip slip")
	}
	var tb bytes.Buffer
	tw := tar.NewWriter(&tb)
	tw.WriteHeader(&tar.Header{Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
	tw.WriteHeader(&tar.Header{Name: "ok.txt", Typeflag: tar.TypeReg, Size: 2, Mode: 0o644})
	tw.Write([]byte("ok"))
	tw.Close()
	os.WriteFile(filepath.Join(home, "up.tar"), tb.Bytes(), 0o644)
	m = must(call(t, home, "", "extract", "--path", "up.tar", "--to", "t"))
	if m["files"] != float64(1) || m["skipped"] != float64(1) {
		t.Fatalf("tar: %v", m)
	}
	if _, err := os.Lstat(filepath.Join(home, "t/evil")); err == nil {
		t.Fatal("a link was made")
	}

	// Compress a folder and unpack it again.
	must(call(t, home, "", "compress", "--path", "public_html", "--to", "site.zip"))
	m = must(call(t, home, "", "extract", "--path", "site.zip", "--to", "copy"))
	if _, err := os.Stat(filepath.Join(home, "copy/public_html/home.php")); err != nil || m["files"].(float64) < 1 {
		t.Fatalf("round trip: %v %v", m, err)
	}
	if _, err := call(t, home, "", "compress", "--path", "public_html", "--to", "site.zip"); err == nil {
		t.Fatal("an archive was overwritten")
	}
	must(call(t, home, "", "delete", "--path", "copy"))
	if _, err := os.Stat(filepath.Join(home, "copy")); err == nil {
		t.Fatal("not deleted")
	}
}

func TestRootFolderAndUsage(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "secret.txt"), []byte("s"), 0o600)
	// An FTP account's own login: its folder is made when missing, and
	// nothing outside it can be reached.
	m, err := call(t, home, "hello", "write", "--root", "public_html/shop", "--path", "/index.html")
	if err != nil || m["size"] != float64(5) {
		t.Fatalf("write in the folder: %v %v", m, err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "public_html/shop/index.html")); string(b) != "hello" {
		t.Fatalf("written: %q", b)
	}
	m, err = call(t, home, "", "list", "--root", "public_html/shop", "--path", "/")
	if entries, _ := m["entries"].([]any); err != nil || len(entries) != 1 {
		t.Fatalf("list of the folder: %v %v", m, err)
	}
	for _, p := range []string{"../../secret.txt", "/../secret.txt", "../secret.txt"} {
		if _, err := call(t, home, "", "read", "--root", "public_html/shop", "--path", p); err == nil {
			t.Fatalf("read %s outside the folder", p)
		}
	}
	if _, err := call(t, home, "", "delete", "--root", "public_html/shop", "--path", "/"); err == nil {
		t.Fatal("deleted the folder itself")
	}
	if _, err := call(t, home, "", "list", "--root", "/", "--path", "."); err == nil {
		t.Fatal("--root / gave the whole home")
	}
	if runtime.GOOS != "windows" {
		// A link in the folder cannot lead back out to the home.
		os.Symlink("..", filepath.Join(home, "public_html/shop/up"))
		if _, err := call(t, home, "", "list", "--root", "public_html/shop", "--path", "up"); err == nil {
			t.Fatal("listed the home through a link")
		}
	}

	os.MkdirAll(filepath.Join(home, "mail/alice.example/info/cur"), 0o700)
	os.WriteFile(filepath.Join(home, "mail/alice.example/info/cur/1"), []byte("12345"), 0o600)
	os.WriteFile(filepath.Join(home, "mail/alice.example/info/cur/2"), []byte("123"), 0o600)
	m, err = call(t, home, "", "usage", "--path", "mail/alice.example/info")
	if err != nil || m["bytes"] != float64(8) || m["files"] != float64(2) || m["truncated"] != false {
		t.Fatalf("usage: %v %v", m, err)
	}
	m, err = call(t, home, "", "usage", "--path", "mail/alice.example/new")
	if err != nil || m["bytes"] != float64(0) || m["files"] != float64(0) {
		t.Fatalf("usage of a mailbox without mail: %v %v", m, err)
	}
}

func TestUpload(t *testing.T) {
	home := t.TempDir()
	big := strings.Repeat("x", 3<<20) // larger than one write call
	m, err := call(t, home, big, "upload", "--path", "public_html/video.bin")
	if err == nil {
		t.Fatal("upload into a missing folder")
	}
	if _, err := call(t, home, "", "mkdir", "--path", "public_html"); err != nil {
		t.Fatal(err)
	}
	m, err = call(t, home, big, "upload", "--path", "public_html/video.bin")
	if err != nil || m["size"] != float64(len(big)) {
		t.Fatalf("upload: %v %v", m, err)
	}
	// A second upload replaces the file whole, and leaves no temporary file.
	if _, err := call(t, home, "short", "upload", "--path", "public_html/video.bin"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "public_html/video.bin")); string(b) != "short" {
		t.Fatalf("replaced: %d bytes", len(b))
	}
	entries, _ := os.ReadDir(filepath.Join(home, "public_html"))
	if len(entries) != 1 {
		t.Fatalf("left behind: %v", entries)
	}
	// ".." cannot climb out: the path stays inside the home.
	_, _ = call(t, home, "x", "upload", "--path", "../outside.bin")
	if _, err := os.Stat(filepath.Join(filepath.Dir(home), "outside.bin")); err == nil {
		t.Fatal("a file was written outside the home")
	}
	if _, err := call(t, home, "x", "upload", "--path", "/"); err == nil {
		t.Fatal("upload over the home itself")
	}
}
