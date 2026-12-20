package panelapi

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

// A failed change must not close the account for every later one.
func TestAnAccountStaysUsableAfterAFailure(t *testing.T) {
	e := newCertEnv(t, Config{})
	last, done, broken := map[string]any{"Generation": 3.0}, 0, true
	e.hook = func(req map[string]any) (agentclient.Response, error) { // as the real agent counts
		no := func(why string) (agentclient.Response, error) {
			return agentclient.Response{}, &agentclient.Rejected{Reason: why}
		}
		if req["Action"] != "configure-cron" {
			return agentclient.Response{OK: true}, nil
		}
		g, seen := req["Generation"].(float64), last["Generation"].(float64)
		switch {
		case g < seen:
			return no(fmt.Sprintf("stale generation; the last one was %.0f", seen))
		case g == seen && jsonText(req["Jobs"]) != jsonText(last["Jobs"]):
			return no("conflicting operation at existing generation")
		}
		last = req
		if broken {
			return no("the disk is full")
		}
		done++
		return agentclient.Response{OK: true}, nil
	}
	change := func(name string) error {
		return e.srv.applyAccountChange(context.Background(), "alice", func(a panelauth.ManagedAccount, gen int64) any {
			return agentclient.ConfigureCronRequest{Action: "configure-cron", Account: a.Account, Owner: a.Owner, Generation: gen,
				Jobs: []agentclient.CronJobSpec{{Name: name, Schedule: "@daily", Command: "/bin/true"}}}
		})
	}
	var no *agentclient.Rejected
	if err := change("a"); !errors.As(err, &no) || no.Reason != "the disk is full" {
		t.Fatalf("the failure: %v", err)
	}
	broken = false
	if err := change("b"); err != nil || done != 1 {
		t.Fatalf("another change afterwards: %v", err)
	}
	// Somebody else's change took the next number, and the one after.
	for _, ahead := range []float64{1, 2, 1000} {
		last = map[string]any{"Generation": last["Generation"].(float64) + ahead, "Jobs": "theirs"}
		if err := change("c"); err != nil {
			t.Fatalf("%v numbers behind: %v", ahead, err)
		}
	}
	acct, _ := e.auth.GetManagedAccount(context.Background(), "alice")
	if float64(acct.Gen) != last["Generation"] {
		t.Fatalf("the panel counts %d, the agent %v", acct.Gen, last["Generation"])
	}
	before := len(e.actions("configure-cron"))
	if err := change("d"); err != nil || len(e.actions("configure-cron")) != before+1 {
		t.Fatalf("in step again, one request is enough: %v", err)
	}
	// Numbers never go back, also when an older copy of the account is saved.
	acct.Gen = 1
	_ = e.auth.UpsertManagedAccount(context.Background(), acct)
	if now, _ := e.auth.GetManagedAccount(context.Background(), "alice"); now.Gen < 1000 {
		t.Fatalf("the number went back to %d", now.Gen)
	}
}
