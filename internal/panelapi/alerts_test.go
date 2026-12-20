package panelapi

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adios-panel/adiospanel/internal/agentclient"
	"github.com/adios-panel/adiospanel/internal/panelauth"
)

const testBotToken = "123456789:AAexampleexampleexampleexample123"

type alertEnv struct {
	srv  *Server
	auth *panelauth.Store
	mu   sync.Mutex
	// What the fake agent reports.
	diskUsed    int
	failed      []string
	agentDown   bool
	mails       []map[string]any
	hooks       []map[string]any
	telegrams   []string
	rootSecret  string
	hookSecret  string
	badSignatre bool
}

func newAlertEnv(t *testing.T) *alertEnv {
	auth, err := panelauth.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { auth.Close() })
	e := &alertEnv{auth: auth, diskUsed: 91, failed: []string{"adios-offsite-backup.service"}, hookSecret: "hook-secret-1"}
	ctx := context.Background()
	e.rootSecret, _ = auth.CreateUser(ctx, "root", panelauth.RoleAdmin, "root", "Password-1234!", "")
	now, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now())
	_ = auth.EnableTOTP(ctx, "root", now)
	if _, err := auth.CreateUser(ctx, "alice", panelauth.RoleUser, "seller1", "Password-1234!", ""); err != nil {
		t.Fatal(err)
	}
	if err := auth.UpsertManagedAccount(ctx, panelauth.ManagedAccount{
		Account: "alice", Owner: "seller1", Domain: "alice.example.test", Plan: "starter", Shell: "sftp", Gen: 1,
	}); err != nil {
		t.Fatal(err)
	}

	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(e.hookSecret))
		mac.Write(body)
		e.mu.Lock()
		defer e.mu.Unlock()
		if r.Header.Get("X-Adios-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			e.badSignatre = true
		}
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		e.hooks = append(e.hooks, m)
	}))
	t.Cleanup(hook.Close)
	tg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		if r.URL.Path != "/bot"+testBotToken+"/sendMessage" || m["chat_id"] != "-1001234567890" {
			w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
			return
		}
		e.mu.Lock()
		e.telegrams = append(e.telegrams, m["text"].(string))
		e.mu.Unlock()
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(tg.Close)

	e.srv, _ = NewServer(Config{
		Auth: auth, AgentSocket: "/run/adios-agent.sock", TelegramAPI: tg.URL,
		AlertHTTPClient: &http.Client{Timeout: 5 * time.Second},
		ApplyAgent: func(_ context.Context, _ string, req any) (agentclient.Response, error) {
			b, _ := json.Marshal(req)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			e.mu.Lock()
			defer e.mu.Unlock()
			var d any
			switch m["Action"] {
			case "host-health":
				if e.agentDown {
					return agentclient.Response{}, errors.New("connection refused")
				}
				d = map[string]any{"hostname": "web1.example.net", "failed_units": e.failed,
					"disks":      []map[string]any{{"path": "/", "used_percent": e.diskUsed, "inodes_used_percent": 10, "free_bytes": 8 << 30}},
					"mail_queue": map[string]any{"total": 3, "deferred": 1}}
			case "offsite-status":
				d = map[string]any{"settings": map[string]any{"enabled": true}, "last_run": map[string]any{
					"finished": time.Now().Unix() - 3600, "accounts": 2, "retention": "done",
					"results": []map[string]any{{"account": "alice", "state": "done"}, {"account": "bob", "state": "failed", "error": "the backup target did not answer in time"}},
					"server":  map[string]any{"state": "done"}}}
			case "send-alert-mail":
				e.mails = append(e.mails, m)
				d = map[string]any{"sent": 1}
			}
			raw, _ := json.Marshal(d)
			return agentclient.Response{OK: true, Details: raw}, nil
		},
	})
	st := panelauth.DefaultAlertSettings()
	st.Emails = []string{"ops@example.com"}
	st.TelegramToken, st.TelegramChat = testBotToken, "-1001234567890"
	st.WebhookURL, st.WebhookSecret = hook.URL, e.hookSecret
	st.DailySummary, st.SummaryHour = false, 3
	if msg := validateAlertSettings(&st); msg != "" {
		t.Fatalf("settings: %s", msg)
	}
	if err := auth.SaveAlertSettings(ctx, st); err != nil {
		t.Fatal(err)
	}
	_ = auth.SaveTLSCert(ctx, panelauth.TLSCert{Domain: "shop.example", Account: "alice", Source: "acme", State: "failed",
		NotAfter: time.Now().Add(50 * time.Hour).Unix(), LastError: "shop.example has no address in DNS yet"})
	return e
}

func (e *alertEnv) counts() (int, int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.mails), len(e.telegrams), len(e.hooks)
}

func TestAlertLifecycle(t *testing.T) {
	e := newAlertEnv(t)
	ctx := context.Background()
	now := time.Now()
	check := func(at time.Time) alertReport {
		rep, err := e.srv.checkAlerts(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	// First check: four problems, one report on each channel.
	rep := check(now)
	if len(rep.Opened) != 4 || len(rep.Open) != 4 {
		t.Fatalf("opened: %+v", rep.Opened)
	}
	if m, tg, h := e.counts(); m != 1 || tg != 1 || h != 1 {
		t.Fatalf("deliveries: mail %d telegram %d webhook %d", m, tg, h)
	}
	e.mu.Lock()
	mail, hook, tgText, badSig := e.mails[0], e.hooks[0], e.telegrams[0], e.badSignatre
	e.mu.Unlock()
	if mail["Subject"] != "AdiosPanel web1.example.net: 4 new problems" || mail["To"].([]any)[0] != "ops@example.com" {
		t.Fatalf("mail: %v", mail)
	}
	body := mail["Body"].(string)
	for _, want := range []string{"[HIGH] Disk / is 91% full", "[CRITICAL] Service adios-offsite-backup.service has failed",
		"[CRITICAL] The last nightly backup had 1 problem(s)", "bob: the backup target did not answer in time",
		"[CRITICAL] The certificate for shop.example expires in 2 days", "no address in DNS"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
	if strings.Contains(body, "mail queue") {
		t.Fatal("3 queued messages are below the alert level")
	}
	if badSig || hook["kind"] != "alerts" || len(hook["opened"].([]any)) != 4 || !strings.HasPrefix(tgText, "AdiosPanel web1.example.net: 4 new problems") {
		t.Fatalf("webhook %v (bad signature %v), telegram %q", hook, badSig, tgText)
	}

	// The same problems again: nothing new to say.
	if rep := check(now.Add(5 * time.Minute)); !rep.empty() {
		t.Fatalf("reported twice: %+v", rep)
	}
	if m, _, _ := e.counts(); m != 1 {
		t.Fatal("a repeated problem was sent again")
	}

	// Worse: the disk crosses the critical level.
	e.mu.Lock()
	e.diskUsed = 96
	e.mu.Unlock()
	if rep := check(now.Add(10 * time.Minute)); len(rep.Worse) != 1 || rep.Worse[0].Severity != "critical" {
		t.Fatalf("worse: %+v", rep)
	}
	if e.mails[len(e.mails)-1]["Subject"] != "AdiosPanel web1.example.net: 1 new problem" {
		t.Fatalf("subject: %v", e.mails[len(e.mails)-1]["Subject"])
	}

	// A day later the open problems are reminded once.
	if rep := check(now.Add(25 * time.Hour)); len(rep.Reminders) != 4 {
		t.Fatalf("reminders: %+v", rep)
	}

	// The service recovers: not solved after one missing check, solved after the grace time.
	e.mu.Lock()
	e.failed = nil
	e.mu.Unlock()
	if rep := check(now.Add(25*time.Hour + 5*time.Minute)); len(rep.Resolved) != 0 {
		t.Fatal("solved after one missing check")
	}
	rep = check(now.Add(25*time.Hour + 15*time.Minute))
	if len(rep.Resolved) != 1 || len(rep.Open) != 3 {
		t.Fatalf("solved: %+v", rep)
	}
	if e.mails[len(e.mails)-1]["Subject"] != "AdiosPanel web1.example.net: 1 problem solved" {
		t.Fatalf("subject: %v", e.mails[len(e.mails)-1]["Subject"])
	}

	// The daily summary goes out once in its hour.
	st, _ := e.auth.GetAlertSettings(ctx)
	st.DailySummary, st.SummaryHour = true, now.Add(26*time.Hour).Hour()
	_ = e.auth.SaveAlertSettings(ctx, st)
	before, _, _ := e.counts()
	check(now.Add(26 * time.Hour))
	check(now.Add(26*time.Hour + 5*time.Minute))
	after, _, _ := e.counts()
	if after != before+1 || !strings.Contains(e.mails[len(e.mails)-1]["Subject"].(string), "daily summary, 3 open problems") {
		t.Fatalf("summary: %d -> %d, %v", before, after, e.mails[len(e.mails)-1]["Subject"])
	}

	// An agent that does not answer is a problem in itself.
	e.mu.Lock()
	e.agentDown = true
	e.mu.Unlock()
	rep = check(now.Add(27 * time.Hour))
	found := false
	for _, a := range rep.Opened {
		found = found || a.Key == "agent"
	}
	if !found {
		t.Fatalf("agent down: %+v", rep.Opened)
	}
	// What could not be checked is not reported as solved.
	if len(rep.Resolved) != 0 {
		t.Fatalf("unchecked problems were reported solved: %+v", rep.Resolved)
	}
}

func TestAlertSettingsAPI(t *testing.T) {
	e := newAlertEnv(t)
	ctx := context.Background()
	// Two problems of the server's own and one of alice's.
	for _, a := range []panelauth.Alert{
		{Key: "disk:/", Severity: "high", Title: "Disk / is 91% full", OpenedAt: 1, LastSeen: 1},
		{Key: "guard:attacked:panel:root", Severity: "high", Title: "Many addresses are trying the panel login of root", OpenedAt: 1, LastSeen: 1},
		{Key: "quota:alice", Severity: "warning", Title: "Account alice has used 92% of its disk quota", OpenedAt: 1, LastSeen: 1},
	} {
		if _, err := e.auth.InsertAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	// An account sees its own problems and none of the server's.
	alice := login(t, e.srv.Handler(), "alice", "Password-1234!", "")
	code, out := alice.do("GET", "/api/v1/alerts", nil)
	open, _ := out["open"].([]any)
	if code != 200 || out["scope"] != "account" || out["account"] != "alice" || len(open) != 1 {
		t.Fatalf("own alerts: %d %v", code, out)
	}
	if open[0].(map[string]any)["key"] != "quota:alice" {
		t.Fatalf("own alerts: %v", open)
	}
	if _, has := out["delivery"]; has {
		t.Fatalf("the admin's own channels were shown to an account: %v", out)
	}
	if code, _ := alice.do("GET", "/api/v1/alerts?account=bob", nil); code != 404 && code != 403 {
		t.Fatalf("a user read another account's alerts: %d", code)
	}
	next, _ := panelauth.ComputeTOTP(e.rootSecret, time.Now().Add(30*time.Second))
	root := login(t, e.srv.Handler(), "root", "Password-1234!", next)
	code, out = root.do("GET", "/api/v1/alerts/settings", nil)
	raw, _ := json.Marshal(out)
	if code != 200 || strings.Contains(string(raw), testBotToken) || strings.Contains(string(raw), "hook-secret-1") {
		t.Fatalf("settings: %d %s", code, raw)
	}
	st := out["settings"].(map[string]any)
	if st["telegram_token_set"] != true || st["webhook_secret_set"] != true {
		t.Fatalf("set flags: %v", st)
	}
	for _, bad := range []map[string]any{
		{"emails": []string{"not an address"}},
		{"telegram_chat": "chat; rm -rf"},
		{"telegram_token": "nope"},
		{"webhook_url": "ftp://example.com/x"},
		{"webhook_url": "http://example.com/hook"},
		{"disk_warn": 95, "disk_high": 90},
		{"mail_via": "smtp", "smtp_host": ""},
	} {
		body := map[string]any{"enabled": true, "emails": []string{"ops@example.com"}, "mail_via": "server", "smtp_port": 587,
			"smtp_security": "starttls", "summary_hour": 8, "disk_warn": 80, "disk_high": 90, "disk_critical": 95,
			"mail_queue_max": 500, "reminder_hours": 24}
		for k, v := range bad {
			body[k] = v
		}
		if code, out := root.do("POST", "/api/v1/alerts/settings", body); code != 400 {
			t.Fatalf("accepted %v: %d %v", bad, code, out)
		}
	}
	// Saving without secrets keeps them.
	good := map[string]any{"enabled": true, "emails": []string{" ops@example.com ", ""}, "mail_via": "server", "smtp_port": 587,
		"smtp_security": "starttls", "telegram_chat": "-1001234567890", "summary_hour": 8, "disk_warn": 85, "disk_high": 90,
		"disk_critical": 97, "mail_queue_max": 500, "reminder_hours": 0}
	if code, out := root.do("POST", "/api/v1/alerts/settings", good); code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	saved, _ := e.auth.GetAlertSettings(context.Background())
	if saved.TelegramToken != testBotToken || len(saved.Emails) != 1 || saved.DiskWarn != 85 {
		t.Fatalf("saved: %+v", saved)
	}
	code, out = root.do("POST", "/api/v1/alerts/test", nil)
	res, _ := out["results"].(map[string]any)
	if code != 200 || res["email"] != "ok" || res["telegram"] != "ok" {
		t.Fatalf("test: %d %v", code, out)
	}
	if code, out := root.do("POST", "/api/v1/alerts/check", nil); code != 200 || out["open"] != float64(4) {
		t.Fatalf("check now: %d %v", code, out)
	}
	if code, out := root.do("GET", "/api/v1/alerts", nil); code != 200 || len(out["open"].([]any)) != 4 || out["open"].([]any)[0].(map[string]any)["severity"] != "critical" {
		t.Fatalf("list: %d %v", code, out)
	}
}

// A Telegram error never carries the bot token, which is in the URL.
func TestTelegramErrorsHideTheToken(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	s, _ := NewServer(Config{Auth: &panelauth.Store{}, TelegramAPI: "http://" + addr, AlertHTTPClient: &http.Client{Timeout: 2 * time.Second}})
	err := s.sendTelegram(context.Background(), panelauth.AlertSettings{TelegramToken: testBotToken, TelegramChat: "-1"}, "x")
	if err == nil || strings.Contains(err.Error(), testBotToken) || strings.Contains(err.Error(), "AAexample") {
		t.Fatalf("error: %v", err)
	}
}

func TestSMTPDelivery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type got struct{ auth, data string }
	done := make(chan got, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { c.Write([]byte(s + "\r\n")) }
		say("220 fake ESMTP")
		var g got
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					g.data = data.String()
					say("250 queued")
					continue
				}
				data.WriteString(line)
				continue
			}
			cmd := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				c.Write([]byte("250-fake\r\n250 AUTH PLAIN\r\n"))
			case strings.HasPrefix(cmd, "AUTH PLAIN"):
				g.auth = strings.TrimPrefix(cmd, "AUTH PLAIN ")
				say("235 ok")
			case cmd == "DATA":
				inData = true
				say("354 go on")
			case cmd == "QUIT":
				say("221 bye")
				done <- g
				return
			default:
				say("250 ok")
			}
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	st := panelauth.AlertSettings{MailVia: "smtp", SMTPHost: host, SMTPSecurity: "none", SMTPUser: "alerts", SMTPPassword: "s3cret",
		SMTPFrom: "alerts@example.com", Emails: []string{"ops@example.com"}}
	st.SMTPPort, _ = strconv.Atoi(port)
	s, _ := NewServer(Config{Auth: &panelauth.Store{}})
	s.alerts.setServer("web1.example.net")
	if err := s.sendAlertEmail(context.Background(), st, "AdiosPanel web1: 1 new problem\r\nBcc: x@evil.example", "Disk / is 91% full — ünïcode\nsecond line"); err != nil {
		t.Fatal(err)
	}
	g := <-done
	cred, _ := base64.StdEncoding.DecodeString(g.auth)
	if string(cred) != "\x00alerts\x00s3cret" {
		t.Fatalf("login: %q", cred)
	}
	head, body, _ := strings.Cut(g.data, "\r\n\r\n")
	if !strings.Contains(head, "Subject: AdiosPanel web1: 1 new problem??Bcc: x@evil.example\r\n") || strings.Contains(head, "\r\nBcc:") {
		t.Fatalf("a header was injected:\n%s", head)
	}
	if !strings.Contains(head, "Content-Transfer-Encoding: quoted-printable") || !strings.Contains(body, "=C3=BC") {
		t.Fatalf("body is not quoted-printable UTF-8:\n%s", body)
	}
}

// The exact JSON the agent's protocol test parses.
func TestSendAlertMailWireFormat(t *testing.T) {
	got, _ := json.Marshal(agentclient.SendAlertMailRequest{Action: "send-alert-mail", Owner: "root",
		To: []string{"ops@example.com"}, Subject: "AdiosPanel web1: 1 new problem", Body: "Disk / is 91% full.", Generation: 1})
	want := `{"Action":"send-alert-mail","Owner":"root","To":["ops@example.com"],"Subject":"AdiosPanel web1: 1 new problem","Body":"Disk / is 91% full.","Generation":1}`
	if string(got) != want {
		t.Fatalf("wire format changed:\n got %s\nwant %s", got, want)
	}
}
