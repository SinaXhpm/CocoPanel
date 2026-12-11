package panelapi

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func TestTrainingRequiresScopedQueueAndLearnerConfirmation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	auth, err := panelauth.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Close()
	ctx := context.Background()
	acct := panelauth.ManagedAccount{Account: "alice", Owner: "seller", Domain: "alice.example.test", Gen: 4}
	if err := auth.UpsertManagedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	event := panelauth.MailEventRecord{Account: acct.Account, Owner: acct.Owner, Domain: acct.Domain, QueueID: "AB12", Status: "quarantined", QuarantineState: "held"}
	id, err := auth.RecordMailEvent(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Auth: auth, AgentSocket: "/test/socket"}
	for _, tc := range []struct {
		name, role, action, reply string
		fail, unavailable         bool
		status                    int
		calls                     int
	}{
		{"tenant", "user", "train-ham", "", false, false, 403, 0},
		{"unavailable", "admin", "train-ham", "", false, true, 503, 0},
		{"learner rejected", "admin", "train-spam", "", true, false, 400, 1},
		{"unconfirmed", "admin", "train-spam", "{}", false, false, 502, 1},
		{"learned", "admin", "train-ham", `{"trained":true}`, false, false, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			testCfg := cfg
			if tc.unavailable {
				testCfg.AgentSocket = ""
			}
			testCfg.ApplyAgent = func(_ context.Context, _ string, raw any) (agentclient.Response, error) {
				calls++
				req := raw.(agentclient.MailQueueActionRequest)
				if req.QueueID != event.QueueID || req.Domain != event.Domain || req.Generation != 5 || req.MailAction != tc.action {
					t.Fatalf("unexpected request: %+v", req)
				}
				if tc.fail {
					return agentclient.Response{}, errors.New("failed")
				}
				return agentclient.Response{OK: true, Details: []byte(tc.reply)}, nil
			}
			s := &Server{cfg: testCfg}
			req := httptest.NewRequest("POST", "/api/v1/email/actions", strings.NewReader(fmt.Sprintf(`{"action":%q,"event_id":%d}`, tc.action, id)))
			w := httptest.NewRecorder()
			s.handleEmailAction(w, req, panelauth.Session{Username: "alice", Owner: "seller", Role: tc.role}, "")
			if w.Code != tc.status || calls != tc.calls {
				t.Fatalf("status %d calls %d, response %s", w.Code, calls, w.Body.String())
			}
			ev, err := auth.GetMailEvent(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			gotAcct, err := auth.GetManagedAccount(ctx, "alice")
			if err != nil {
				t.Fatal(err)
			}
			wantState, gen := "held", int64(4)
			if tc.status == 200 {
				wantState, gen = "trained-ham", 5
			}
			if ev.Status != "quarantined" || ev.QuarantineState != wantState || gotAcct.Gen != gen {
				t.Fatal("incorrect delivery status, training or generation")
			}
		})
	}
}
