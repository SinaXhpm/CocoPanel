package acmeissue

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/acmeissue/acmetest"
)

// TestPebble issues real certificates from Pebble, Let's Encrypt's test CA,
// answering HTTP-01 from a challenge folder. See acmetest.Start for setup.
func TestPebble(t *testing.T) {
	challenges := filepath.Join(t.TempDir(), "acme-challenge")
	os.Mkdir(challenges, 0o755)
	p := acmetest.Start(t, challenges)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	is := &Issuer{ChallengeDir: challenges, HTTPClient: p.Client}
	newAcct := func(id string, eab *EAB) Account {
		key, _, err := NewAccountKey()
		if err != nil {
			t.Fatal(err)
		}
		return Account{CA: CA{ID: id, Name: id, Directory: p.Directory, NeedsEAB: true}, Key: key, EAB: eab}
	}
	good := &EAB{KID: p.KID, HMACKey: p.MAC}
	names := []string{"shop.example", "www.shop.example", "mail.shop.example"}

	// No key, then a wrong key: both fail, and the third CA issues.
	cert, tries, err := is.IssueFirst(ctx, []Account{
		newAcct("no-key", nil),
		newAcct("wrong-key", &EAB{KID: p.KID, HMACKey: "d3Jvbmc"}),
		newAcct("pebble", good),
	}, names)
	if err != nil {
		t.Fatalf("issue: %v (%+v)", err, tries)
	}
	if len(tries) != 3 || tries[0].Err == "" || tries[1].Err == "" || tries[2].Err != "" || cert.CA != "pebble" {
		t.Fatalf("fallback attempts: %+v", tries)
	}
	if !strings.Contains(tries[0].Err, "needs an EAB key") {
		t.Fatalf("first attempt: %s", tries[0].Err)
	}
	for _, n := range names {
		if err := cert.Leaf.VerifyHostname(n); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.HasPrefix(cert.KeyPEM, "-----BEGIN PRIVATE KEY-----") || strings.Count(cert.CertPEM, "BEGIN CERTIFICATE") < 2 {
		t.Fatal("expected a PKCS #8 key and a full chain")
	}
	if left, _ := os.ReadDir(challenges); len(left) != 0 {
		t.Fatalf("challenge files left behind: %d", len(left))
	}

	// Pebble offers renewal information for the new certificate.
	id, err := CertID(cert.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	w, ok, err := RenewalWindow(ctx, p.Client, p.Directory, id)
	if err != nil || !ok || !w.End.After(w.Start) || w.End.After(cert.NotAfter) {
		t.Fatalf("renewal window: %+v %v %v", w, ok, err)
	}

	// A name whose challenge is not served fails with the CA's reason.
	unserved := &Issuer{ChallengeDir: t.TempDir(), HTTPClient: p.Client}
	_, err = unserved.Issue(ctx, newAcct("pebble", good), []string{"broken.example"})
	if err == nil || !strings.Contains(err.Error(), "broken.example") {
		t.Fatalf("an unserved challenge must fail: %v", err)
	}
	fmt.Fprintln(os.Stderr, "pebble: issued for", strings.Join(names, ", "), "until", cert.NotAfter.Format(time.DateOnly))
}

// TestPebbleWildcard gets a wildcard certificate over DNS-01: the domain and
// its wildcard share one record name, so both answers are published at once.
func TestPebbleWildcard(t *testing.T) {
	p := acmetest.Start(t, t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	key, _, err := NewAccountKey()
	if err != nil {
		t.Fatal(err)
	}
	acct := Account{CA: CA{ID: "pebble", Name: "Pebble", Directory: p.Directory, NeedsEAB: true}, Key: key, EAB: &EAB{KID: p.KID, HMACKey: p.MAC}}
	var waited []string
	is := &Issuer{DNS: acmetest.TXT{}, HTTPClient: p.Client, DNSWait: func(_ context.Context, domain string, values []string) error {
		waited = append(waited, fmt.Sprintf("%s=%d", domain, len(values)))
		return nil
	}}
	cert, err := is.Issue(ctx, acct, []string{"shop.example", "*.shop.example"})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"shop.example", "www.shop.example", "anything.shop.example"} {
		if err := cert.Leaf.VerifyHostname(n); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(waited, []string{"shop.example=2"}) {
		t.Fatalf("published answers: %v", waited)
	}

	// Answers that never become visible stop before the CA checks them.
	is.DNSWait = func(context.Context, string, []string) error { return errors.New("not visible in public DNS") }
	if _, err := is.Issue(ctx, acct, []string{"*.late.example"}); err == nil || err.Error() != "late.example: not visible in public DNS" {
		t.Fatalf("unseen record: %v", err)
	}
}
