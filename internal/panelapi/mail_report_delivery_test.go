package panelapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestReportMailRejectsInvalidDelivery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	const domain = "alice.example.test"
	if err := store.UpsertManagedAccount(ctx, panelauth.ManagedAccount{Account: "alice", Owner: "seller", Domain: domain}); err != nil {
		t.Fatal(err)
	}
	const xml = "<feedback><report_metadata><org_name>Fixture</org_name><report_id>r</report_id></report_metadata><policy_published><domain>alice.example.test</domain></policy_published></feedback>"
	const header = "To: dmarc@alice.example.test\r\nContent-Type: application/xml\r\n\r\n"
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(bytes.Repeat([]byte{'a'}, (1<<20)+1)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, recipient, message string }{
		{"foreign envelope", "dmarc@other.example.test", header + xml},
		{"foreign report", "dmarc@" + domain, header + strings.Replace(xml, domain, "other.example.test", 1)},
		{"wrong mailbox", "info@" + domain, header + xml},
		{"oversized expansion", "dmarc@" + domain, "Content-Type: application/gzip\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(compressed.Bytes())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := DeliverMailReport(ctx, store, "alice", tc.recipient, strings.NewReader(tc.message)); !errors.Is(err, ErrInvalidReportMail) {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
	reports, err := store.ListDomainReports(ctx, panelauth.RoleAdmin, "", "", 10)
	if err != nil || len(reports) != 0 {
		t.Fatalf("stored reports %v, error %v", reports, err)
	}
	if err := DeliverMailReport(ctx, store, "alice", "dmarc@"+domain, strings.NewReader(header+xml)); err != nil {
		t.Fatal(err)
	}
	reports, err = store.ListDomainReports(ctx, panelauth.RoleAdmin, "", "", 10)
	if err != nil || len(reports) != 1 {
		t.Fatalf("expected one report: %v, %v", reports, err)
	}
	collision := reports[0]
	collision.Account, collision.Owner, collision.TotalCount = "other", "neighbor", 42
	if err := store.SaveDomainReport(ctx, collision); err == nil {
		t.Fatal("duplicate report ID updated another account's report")
	}
}
