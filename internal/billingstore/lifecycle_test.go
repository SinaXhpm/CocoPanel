package billingstore

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/billing"
	"github.com/coco-panel/cocopanel/internal/agentclient"
)

func TestFullLifecycleThroughAgentBridgeAndIdempotency(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	store.AgentSocket = "/run/coco-agent.sock"
	store.IdentityDir = "/var/lib/coco-account-id"

	var dispatched []any
	// The registry: alice's IDs until they are retired. The first retire
	// fails, as for an account deleted before names could be used again.
	var retires []string
	retired := false
	store.RetireID = func(_ context.Context, _ string, owner, account string) error {
		retires = append(retires, owner+"/"+account)
		if len(retires) == 1 {
			return errors.New("registry busy")
		}
		retired = true
		return nil
	}
	store.ReserveID = func(_ context.Context, _ string, owner, account string) (uint32, uint32, error) {
		if retired {
			return 40002, 100002, nil
		}
		return 40001, 100001, nil
	}
	terminated := false
	store.ApplyAgent = func(_ context.Context, _ string, req any) (agentclient.Response, error) {
		dispatched = append(dispatched, req)
		if c, ok := req.(agentclient.CreateAccountRequest); ok && terminated && c.UID == 40001 {
			return agentclient.Response{}, &agentclient.Rejected{Reason: agentclient.RetiredIdentity}
		}
		if _, ok := req.(agentclient.TerminateAccountRequest); ok {
			terminated = true
		}
		return agentclient.Response{OK: true}, nil
	}

	ctx := context.Background()
	diskStarter := int64(1024)
	diskPro := int64(4096)
	err = store.Publish(ctx, Snapshot{
		Owner: "seller",
		AsOf:  time.Now(),
		Plans: []billing.Plan{
			{Name: "starter", Limits: &billing.PlanLimits{DiskMiB: &diskStarter}},
			{Name: "pro", Limits: &billing.PlanLimits{DiskMiB: &diskPro}},
		},
		Accounts: []billing.Account{},
	})
	if err != nil {
		t.Fatal(err)
	}

	prefix := netip.MustParsePrefix("127.0.0.1/32")
	expires := time.Now().Add(time.Hour)
	readOnlyTok, err := store.Issue(ctx, "seller", "whm", prefix, expires, DefaultCommands("whm"))
	if err != nil {
		t.Fatal(err)
	}
	if svc := store.Authorize(ctx, "whm", "createacct", "seller", readOnlyTok, netip.MustParseAddr("127.0.0.1")); svc != nil {
		t.Fatal("read/package token must not authorize createacct")
	}

	fullTok, err := store.Issue(ctx, "seller", "whm", prefix, expires, AllWHMCSCommands("whm"))
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddr("127.0.0.1")

	apply := func(cmd string, ch billing.Change) billing.Account {
		svc := store.Authorize(ctx, "whm", cmd, "seller", fullTok, peer)
		if svc == nil {
			t.Fatalf("authorization failed for %s", cmd)
		}
		acct, err := svc.Apply(ctx, ch)
		if err != nil {
			t.Fatalf("%s failed: %v", cmd, err)
		}
		return acct
	}

	created := apply("createacct", billing.Change{
		Operation: "create",
		User:      "alice",
		Domain:    "alice.example.test",
		Plan:      "starter",
		Password:  "StrongPass123!",
		Email:     "alice@example.test",
	})
	if created.Plan != "starter" || created.Disk == nil || created.Disk.LimitMiB != 1024 {
		t.Fatalf("unexpected created account: %+v", created)
	}
	reqCreate := dispatched[0].(agentclient.CreateAccountRequest)
	if reqCreate.UID != 40001 || reqCreate.Project != 100001 || !strings.HasPrefix(reqCreate.PasswordHash, "$6$") {
		t.Fatalf("unexpected agent create request: %+v", reqCreate)
	}

	// Ensure plaintext password and hash are never written to account_ops.
	var storedFP string
	if err := store.db.QueryRow("SELECT fingerprint FROM account_ops WHERE owner='seller' AND account='alice'").Scan(&storedFP); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedFP, "StrongPass123!") || strings.Contains(storedFP, "$6$") {
		t.Fatalf("password material leaked into SQLite fingerprint: %q", storedFP)
	}

	if !apply("suspendacct", billing.Change{Operation: "suspend", User: "alice", Reason: "overdue"}).Suspended {
		t.Fatal("expected account to be marked suspended")
	}
	if apply("unsuspendacct", billing.Change{Operation: "resume", User: "alice"}).Suspended {
		t.Fatal("expected account to be resumed")
	}
	upgraded := apply("changepackage", billing.Change{Operation: "change-plan", User: "alice", Plan: "pro"})
	if upgraded.Plan != "pro" || upgraded.Disk.LimitMiB != 4096 {
		t.Fatalf("expected upgraded plan & limit, got %+v", upgraded)
	}
	apply("passwd", billing.Change{Operation: "password", User: "alice", Password: "NewStrongPass!99"})
	apply("removeacct", billing.Change{Operation: "terminate", User: "alice", KeepDNS: true})

	accts, err := store.Authorize(ctx, "whm", "listaccts", "seller", fullTok, peer).Accounts(ctx)
	if err != nil || len(accts) != 0 {
		t.Fatalf("expected terminated account removed from inventory, got %+v (err=%v)", accts, err)
	}
	if len(dispatched) != 6 {
		t.Fatalf("expected 6 dispatched requests, got %d", len(dispatched))
	}

	// The name again: the agent refuses the deleted account's IDs, which
	// the failed retire left in the registry, and the create goes on with
	// new ones.
	again := apply("createacct", billing.Change{
		Operation: "create", User: "alice", Domain: "alice.example.test",
		Plan: "starter", Password: "StrongPass123!",
	})
	if again.User != "alice" || len(dispatched) != 8 {
		t.Fatalf("unexpected second create: %+v, %d requests", again, len(dispatched))
	}
	first, second := dispatched[6].(agentclient.CreateAccountRequest), dispatched[7].(agentclient.CreateAccountRequest)
	if first.UID != 40001 || second.UID != 40002 || second.Project != 100002 || second.Generation != first.Generation {
		t.Fatalf("unexpected creates: %+v then %+v", first, second)
	}
	if strings.Join(retires, " ") != "seller/alice seller/alice" {
		t.Fatalf("retired: %v", retires)
	}
}
