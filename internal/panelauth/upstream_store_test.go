package panelauth

import (
	"context"
	"path/filepath"
	"testing"
)

func TestUpstreamBlocks(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := UpstreamBlock{Kind: UpstreamCloudflare, Account: "alice", ZoneID: "z1", Source: "203.0.113.5", Site: "a.example", Mode: "block", Note: "n", Until: 100, Created: 50}
	if b.ID, err = s.AddUpstreamBlock(ctx, b); err != nil {
		t.Fatal(err)
	}
	// One block for an address in a zone of an account; the same address
	// elsewhere is another.
	if _, err := s.AddUpstreamBlock(ctx, b); err == nil {
		t.Fatal("the same block was noted twice")
	}
	for _, x := range []UpstreamBlock{
		{Kind: UpstreamCloudflare, Account: "alice", ZoneID: "z2", Source: b.Source},
		{Kind: UpstreamCloudflare, Account: "bob", ZoneID: "z1", Source: b.Source},
		{Kind: UpstreamNullRoute, Source: b.Source},
	} {
		if _, err := s.AddUpstreamBlock(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	b.Site, b.Until, b.RemoteID = "", 200, "id"
	if err := s.UpdateUpstreamBlock(ctx, b); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListUpstreamBlocks(ctx, UpstreamCloudflare, "alice")
	if err != nil || len(got) != 2 || got[0] != b || got[1].Created == 0 {
		t.Fatalf("%v %+v", err, got)
	}
	if err := s.DeleteUpstreamBlock(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		kind, account string
		n             int
	}{{UpstreamCloudflare, "alice", 1}, {UpstreamCloudflare, "bob", 1}, {UpstreamNullRoute, "", 1}, {UpstreamNullRoute, "alice", 0}} {
		if got, err := s.ListUpstreamBlocks(ctx, x.kind, x.account); err != nil || len(got) != x.n {
			t.Fatalf("%s %s: %v %+v", x.kind, x.account, err, got)
		}
	}
}
