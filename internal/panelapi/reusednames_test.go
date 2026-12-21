package panelapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/agentclient"
	"github.com/coco-panel/cocopanel/internal/panelauth"
)

// The name of a deleted account can be used again: the panel retires its IDs
// in the registry, and when that failed (or the account was deleted before
// names could be used again) it retires them when the agent refuses them.
func TestNameOfADeletedAccount(t *testing.T) {
	ctx := context.Background()
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	sec, err := auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := panelauth.ComputeTOTP(sec, time.Now())
	if err := auth.EnableTOTP(ctx, "root", code); err != nil {
		t.Fatal(err)
	}

	// The registry, and the agent's view: the last number and the UID of
	// each deleted account.
	reserved := map[string]uint32{}
	nextUID := uint32(40000)
	retireFails := false
	var retires int
	type agentAccount struct {
		last    int64
		uid     uint32
		deleted bool
	}
	agent := map[string]*agentAccount{}

	srv, err := NewServer(Config{
		Auth: auth, AgentSocket: "/run/coco-agent.sock", IdentityDir: "/var/lib/coco-account-id",
		ReserveID: func(_ context.Context, _, _, account string) (uint32, uint32, error) {
			if uid, ok := reserved[account]; ok {
				return uid, uid + 60000, nil
			}
			reserved[account] = nextUID
			nextUID++
			return reserved[account], reserved[account] + 60000, nil
		},
		RetireID: func(_ context.Context, _, owner, account string) error {
			retires++
			if retireFails {
				return errors.New("registry busy")
			}
			delete(reserved, account)
			return nil
		},
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			var acct string
			var gen int64
			var create *agentclient.CreateAccountRequest
			switch r := req.(type) {
			case agentclient.CreateAccountRequest:
				acct, gen, create = r.Account, r.Generation, &r
			case agentclient.TerminateAccountRequest:
				acct, gen = r.Account, r.Generation
			case map[string]json.RawMessage: // a request sent again under the next number
				_ = json.Unmarshal(r["Account"], &acct)
				_ = json.Unmarshal(r["Generation"], &gen)
				if string(r["Action"]) == `"create-account"` {
					create = &agentclient.CreateAccountRequest{}
					_ = json.Unmarshal(r["UID"], &create.UID)
				}
			default:
				return agentclient.Response{OK: true}, nil
			}
			a := agent[acct]
			if a == nil {
				a = &agentAccount{}
				agent[acct] = a
			}
			if gen <= a.last {
				return agentclient.Response{}, &agentclient.Rejected{Reason: fmt.Sprintf("stale generation; the last one was %d", a.last)}
			}
			if create != nil {
				if a.deleted && a.uid == create.UID {
					return agentclient.Response{}, &agentclient.Rejected{Reason: agentclient.RetiredIdentity}
				}
				a.uid, a.deleted = create.UID, false
			} else {
				a.deleted = true
			}
			a.last = gen
			return agentclient.Response{OK: true, Account: &agentclient.AccountSummary{Account: acct, UID: a.uid, Generation: gen}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	totp, _ := panelauth.ComputeTOTP(sec, time.Now().Add(30*time.Second))
	root := login(t, srv.Handler(), "root", "Password-1234!", totp)
	create := func() (uint32, int64) {
		t.Helper()
		if code, out := root.do("POST", "/api/v1/accounts", map[string]any{"account": "alice", "domain": "alice.example.test", "plan": "starter"}); code != 201 {
			t.Fatalf("create: %d %v", code, out)
		}
		a, err := auth.GetManagedAccount(ctx, "alice")
		if err != nil {
			t.Fatal(err)
		}
		return agent["alice"].uid, a.Gen
	}
	terminate := func() {
		t.Helper()
		if code, out := root.do("POST", "/api/v1/accounts/action", map[string]any{"action": "terminate", "account": "alice"}); code != 200 {
			t.Fatalf("terminate: %d %v", code, out)
		}
	}

	if uid, gen := create(); uid != 40000 || gen != 1 {
		t.Fatal(uid, gen)
	}
	terminate()
	// New IDs, numbered on from the deleted account's last request.
	if uid, gen := create(); uid != 40001 || gen != 3 || retires != 1 {
		t.Fatal(uid, gen, retires)
	}
	retireFails = true
	terminate()
	retireFails = false
	// The registry still had the old IDs; the agent refused them.
	if uid, gen := create(); uid != 40002 || gen != 5 || retires != 3 {
		t.Fatal(uid, gen, retires)
	}
}
