package acmeissue

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// The example from RFC 9773, section 4.1.
func TestCertIDMatchesRFC9773(t *testing.T) {
	aki, _ := hex.DecodeString("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
	leaf := &x509.Certificate{AuthorityKeyId: aki, SerialNumber: big.NewInt(0x87654321)}
	id, err := CertID(leaf)
	if err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatalf("CertID = %q, %v", id, err)
	}
	if _, err := CertID(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("a certificate without an authority key ID must be refused")
	}
}

func TestNamesForLimitedCAs(t *testing.T) {
	names := []string{"shop.example", "www.shop.example", "mail.shop.example"}
	le, _ := Lookup(Catalog, "letsencrypt")
	if got := NamesFor(le, names); !slices.Equal(got, names) {
		t.Fatalf("Let's Encrypt names = %v", got)
	}
	actalis, _ := Lookup(Catalog, "actalis")
	if got := NamesFor(actalis, names); !slices.Equal(got, names[:2]) {
		t.Fatalf("Actalis names = %v", got)
	}
	for _, ca := range Catalog {
		if ca.ID != "letsencrypt" && !ca.NeedsEAB {
			t.Errorf("%s: every free CA but Let's Encrypt needs an EAB key", ca.ID)
		}
		if ca.NeedsEAB && ca.Steps == "" {
			t.Errorf("%s: the admin needs steps to get the EAB key", ca.ID)
		}
	}
}

func TestRenewAt(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	if got := RenewAt(nb, na, nil); !got.Equal(nb.Add(60 * 24 * time.Hour)) {
		t.Fatalf("without a window: %v", got)
	}
	w := &Window{Start: nb.Add(10 * 24 * time.Hour), End: nb.Add(11 * 24 * time.Hour)}
	for range 50 {
		if got := RenewAt(nb, na, w); got.Before(w.Start) || !got.Before(w.End) {
			t.Fatalf("outside the window: %v", got)
		}
	}
}

func TestRenewalWindow(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dir":
			json.NewEncoder(w).Encode(map[string]string{"renewalInfo": srv.URL + "/ari/"})
		case "/ari/aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE":
			w.Write([]byte(`{"suggestedWindow":{"start":"2026-03-01T00:00:00Z","end":"2026-03-03T00:00:00Z"}}`))
		case "/plain":
			w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	const id = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
	w, ok, err := RenewalWindow(context.Background(), srv.Client(), srv.URL+"/dir", id)
	if err != nil || !ok || w.Start.Day() != 1 || w.End.Day() != 3 {
		t.Fatalf("window = %+v %v %v", w, ok, err)
	}
	if _, ok, err := RenewalWindow(context.Background(), srv.Client(), srv.URL+"/plain", id); ok || err != nil {
		t.Fatalf("a CA without renewal info: %v %v", ok, err)
	}
}

func TestChallengeFileIsCreatedFresh(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("keep"), 0o600)
	link := filepath.Join(dir, "tok")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if err := writeChallenge(link, "answer"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the challenge was written through a link")
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink != 0 {
		t.Fatal("the link was not replaced")
	}
}

// Wildcard names are checked over DNS only, and CAs whose free certificates
// cover just the domain and www are skipped for them, not asked.
func TestWildcardsNeedDNS(t *testing.T) {
	key, _, err := NewAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"shop.example", "*.shop.example"}
	ctx := context.Background()
	is := &Issuer{ChallengeDir: t.TempDir()}
	le, _ := Lookup(Catalog, "letsencrypt")
	if _, err := is.Issue(ctx, Account{CA: le, Key: key}, names); err == nil || err.Error() != "wildcard names can only be checked over DNS" {
		t.Fatalf("HTTP-only wildcard: %v", err)
	}
	actalis, _ := Lookup(Catalog, "actalis")
	_, tries, err := is.IssueFirst(ctx, []Account{{CA: actalis, Key: key}}, names)
	if err == nil || len(tries) != 1 || tries[0].Err != "Actalis's free certificates do not cover wildcard names" {
		t.Fatalf("limited CA: %v %+v", err, tries)
	}
	if !IsWildcard("*.shop.example") || IsWildcard("shop.example") || IsWildcard("a*.shop.example") {
		t.Fatal("IsWildcard")
	}
}
