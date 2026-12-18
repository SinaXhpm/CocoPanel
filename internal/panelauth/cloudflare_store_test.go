package panelauth

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCloudflareTokenSealed(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	const token = "cfut_Abcdefghij0123456789Abcdefghij0123456789x"
	if _, ok, err := st.GetCloudflareToken(ctx, "alice"); ok || err != nil {
		t.Fatalf("a token before any was saved: %v %v", ok, err)
	}
	if err := st.SaveCloudflareToken(ctx, "alice", CloudflareToken{}); err == nil {
		t.Fatal("an empty token was saved")
	}
	saved := CloudflareToken{Token: token, Zones: []string{"alice.test"}, Domains: []string{"alice.test", "shop.alice.test"}}
	if err := st.SaveCloudflareToken(ctx, "alice", saved); err != nil {
		t.Fatal(err)
	}
	raw, _ := st.GetMeta(ctx, "cloudflare:alice")
	if strings.Contains(raw, token) || !strings.Contains(raw, sealedPrefix) {
		t.Fatalf("token stored unsealed: %q", raw)
	}
	got, ok, err := st.GetCloudflareToken(ctx, "alice")
	if err != nil || !ok || got.Token != token || !slices.Equal(got.Domains, saved.Domains) || got.UpdatedAt == 0 {
		t.Fatalf("read back: %v %v %+v", ok, err, got.Zones)
	}
	// A sealed token copied to another account cannot be opened there.
	_ = st.SetMeta(ctx, "cloudflare:bob", raw)
	if _, _, err := st.GetCloudflareToken(ctx, "bob"); err == nil {
		t.Fatal("a token moved to another account was opened")
	}
	if err := st.DeleteCloudflareToken(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetCloudflareToken(ctx, "alice"); ok {
		t.Fatal("a removed token is still there")
	}
}

func TestACMEDNSRecordNotes(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	r := ACMEDNSRecord{Account: "alice", Provider: "cloudflare", ZoneID: "z1", Name: "_acme-challenge.alice.test", Content: "v1"}
	id1, err := st.AddACMEDNSRecord(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	r.Account, r.Content = "bob", "v2"
	if _, err := st.AddACMEDNSRecord(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := st.SetACMEDNSRecordID(ctx, id1, "r1"); err != nil {
		t.Fatal(err)
	}
	mine, _ := st.ListACMEDNSRecords(ctx, "alice")
	if len(mine) != 1 || mine[0].ID != id1 || mine[0].RecordID != "r1" || mine[0].Content != "v1" || mine[0].Created == 0 {
		t.Fatalf("alice's notes: %+v", mine)
	}
	if all, _ := st.ListACMEDNSRecords(ctx, ""); len(all) != 2 {
		t.Fatalf("all notes: %+v", all)
	}
	_ = st.DeleteACMEDNSRecord(ctx, id1)
	_ = st.DeleteACMEDNSRecords(ctx, "bob")
	if all, _ := st.ListACMEDNSRecords(ctx, ""); len(all) != 0 {
		t.Fatalf("notes left: %+v", all)
	}
}
