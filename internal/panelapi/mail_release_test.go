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

func TestQuarantineReleaseConfirmation(t *testing.T) {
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
	id, err := auth.RecordMailEvent(ctx, panelauth.MailEventRecord{
		Account: acct.Account, Owner: acct.Owner, Domain: acct.Domain, QueueID: "AB12", Status: "quarantined", QuarantineState: "held",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, socket, reply string
		status, calls       int
	}{
		{"unavailable", "", "", 503, 0},
		{"rejected", "/socket", "", 400, 1},
		{"missing receipt", "/socket", "{}", 502, 1},
		{"confirmed", "/socket", `{"released":true}`, 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s := Server{cfg: Config{Auth: auth, AgentSocket: tc.socket, ApplyAgent: func(_ context.Context, _ string, raw any) (agentclient.Response, error) {
				calls++
				req := raw.(agentclient.MailQueueActionRequest)
				if req.QueueID != "AB12" || req.Domain != acct.Domain || req.MailAction != "release-queue" || req.Generation != 5 {
					t.Fatalf("unexpected agent request %+v", req)
				}
				if tc.reply == "" {
					return agentclient.Response{}, errors.New("release rejected")
				}
				return agentclient.Response{OK: true, Details: []byte(tc.reply)}, nil
			}}}
			req := httptest.NewRequest("POST", "/api/v1/email/actions", strings.NewReader(fmt.Sprintf(`{"action":"release","event_id":%d}`, id)))
			w := httptest.NewRecorder()
			s.handleEmailAction(w, req, panelauth.Session{Username: acct.Account, Owner: acct.Owner, Role: "user"}, "")
			if w.Code != tc.status || calls != tc.calls {
				t.Fatalf("status %d calls %d, response %s", w.Code, calls, w.Body.String())
			}
			if tc.status == 200 {
				retry := httptest.NewRequest("POST", "/api/v1/email/actions", strings.NewReader(fmt.Sprintf(`{"action":"release","event_id":%d}`, id)))
				repeated := httptest.NewRecorder()
				s.handleEmailAction(repeated, retry, panelauth.Session{Username: acct.Account, Owner: acct.Owner, Role: "user"}, "")
				if repeated.Code != 200 || calls != 1 {
					t.Fatalf("retry status %d, agent calls %d", repeated.Code, calls)
				}
			}
			ev, err := auth.GetMailEvent(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			account, err := auth.GetManagedAccount(ctx, acct.Account)
			if err != nil {
				t.Fatal(err)
			}
			status, quarantine, generation := "quarantined", "held", int64(4)
			if tc.status == 200 {
				status, quarantine, generation = "queued", "released", 5
			}
			if ev.Status != status || ev.QuarantineState != quarantine || account.Gen != generation {
				t.Fatalf("status %s, quarantine %s, generation %d", ev.Status, ev.QuarantineState, account.Gen)
			}
		})
	}
}
