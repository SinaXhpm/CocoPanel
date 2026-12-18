package panelapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adios-panel/adiospanel/internal/panelauth"
)

func (e *loginEnv) post(path string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(b))
	r.RemoteAddr = here
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestEmailResetAndNotices(t *testing.T) {
	e := newLoginEnv(t)
	ctx := context.Background()
	seller := e.signIn(t, "seller1")

	// The account's login gets the owner's address at creation.
	if code, _ := seller.do("POST", "/api/v1/accounts", map[string]any{"account": "ola", "domain": "ola.example.test", "plan": "starter", "password": "Ola-pass-12", "email": "owner@ola.example.test"}); code != 201 {
		t.Fatal("create")
	}
	if u, _ := e.auth.GetUser(ctx, "ola"); u.Email != "owner@ola.example.test" {
		t.Fatalf("email: %+v", u)
	}
	ola := login(t, e.h, "ola", "Ola-pass-12", "")
	if code, _ := ola.do("POST", "/api/v1/users/email", map[string]any{"email": "new@ola.example.test"}); code != 403 {
		t.Fatal("changed own address without the password")
	}
	if code, _ := ola.do("POST", "/api/v1/users/email", map[string]any{"email": "not an address", "current_password": "Ola-pass-12"}); code != 400 {
		t.Fatal("a bad address")
	}
	if code, _ := ola.do("POST", "/api/v1/users/email", map[string]any{"email": "new@ola.example.test", "current_password": "Ola-pass-12"}); code != 200 {
		t.Fatal("own address")
	}

	// A reset link arrives by mail and works once.
	if code, _ := e.post("/api/v1/auth/reset/request", map[string]any{"username": "ola"}); code != 200 {
		t.Fatal("request")
	}
	mails := e.calls("send-alert-mail")
	if len(mails) != 1 || mails[0]["To"].([]any)[0] != "new@ola.example.test" {
		t.Fatalf("mail: %v", mails)
	}
	body := mails[0]["Body"].(string)
	i := strings.Index(body, "?reset=")
	token := strings.Fields(body[i+len("?reset="):])[0]
	if code, _ := e.post("/api/v1/auth/reset", map[string]any{"token": token, "new_password": "short"}); code != 400 {
		t.Fatal("a short password")
	}
	if code, out := e.post("/api/v1/auth/reset", map[string]any{"token": token, "new_password": "Ola-pass-new"}); code != 200 {
		t.Fatalf("reset: %d %v", code, out)
	}
	if code, _ := e.tryLogin("ola", "Ola-pass-new", here); code != 200 {
		t.Fatal("the new password does not work")
	}
	if sets := e.calls("set-password"); len(sets) != 1 || sets[0]["Account"] != "ola" {
		t.Fatalf("the SSH and FTP password must follow: %v", sets)
	}
	if code, _ := ola.do("GET", "/api/v1/auth/me", nil); code != 401 {
		t.Fatal("a reset must end the sessions")
	}
	if code, _ := e.post("/api/v1/auth/reset", map[string]any{"token": token, "new_password": "Ola-pass-again"}); code != 401 {
		t.Fatal("a link worked twice")
	}

	// Unknown logins get the same answer, and nothing is sent.
	code, out := e.post("/api/v1/auth/reset/request", map[string]any{"username": "nobody"})
	if code != 200 || out["ok"] != true || len(e.calls("send-alert-mail")) != 1 {
		t.Fatalf("unknown login: %d %v", code, out)
	}
	// A few requests per address, then a pause.
	for range 3 {
		e.post("/api/v1/auth/reset/request", map[string]any{"username": "nobody"})
	}
	if code, _ := e.post("/api/v1/auth/reset/request", map[string]any{"username": "ola"}); code != 429 {
		t.Fatalf("no limit: %d", code)
	}

}

func TestOwnerNotices(t *testing.T) {
	e := newCertEnv(t, Config{})
	ctx := context.Background()
	_ = e.auth.SetUserEmail(ctx, "alice", "owner@alice.example.test")
	_ = e.auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "alice.example.test", Account: "alice", Source: "acme", State: "ok"})
	e.srv.notifyOwners(ctx, alertReport{
		Opened: []panelauth.Alert{
			{Key: "traffic:alice", Title: "Account alice has used all of its monthly traffic", Detail: "1 GiB of 1 GiB."},
			{Key: "disk:/", Title: "Disk / is 91% full"},
		},
		Worse: []panelauth.Alert{{Key: "cert:alice.example.test", Title: "The certificate for alice.example.test expires in 2 days"}},
	})
	mails := e.actions("send-alert-mail")
	if len(mails) != 2 {
		t.Fatalf("notices: %v", mails)
	}
	for _, m := range mails {
		if m["To"].([]any)[0] != "owner@alice.example.test" || !strings.HasPrefix(m["Subject"].(string), "Your hosting account alice: ") {
			t.Fatalf("notice: %v", m)
		}
	}
}
