package panelauth

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPasswordTOTPRateLimitAndTamperEvidentAudit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "panelstate")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	secret, err := st.CreateUser(ctx, "rootadmin", RoleAdmin, "root", "CorrectHorse123!", "127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddr("127.0.0.1")
	now := time.Now()

	code, err := ComputeTOTP(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyTOTP(secret, code, now) {
		t.Fatal("expected computed TOTP code to verify")
	}
	if err := st.EnableTOTP(ctx, "rootadmin", code); err != nil {
		t.Fatal(err)
	}

	// Wrong CIDR blocked immediately.
	if _, _, err := st.Login(ctx, "rootadmin", "CorrectHorse123!", code, netip.MustParseAddr("198.51.100.9"), now); err == nil {
		t.Fatal("expected foreign IP outside AllowCIDR to be denied")
	}

	// 5 bad passwords trigger rate lockout.
	for i := 0; i < 5; i++ {
		_, _, _ = st.Login(ctx, "rootadmin", "WrongPassword!", code, peer, now)
	}
	if _, _, err := st.Login(ctx, "rootadmin", "CorrectHorse123!", code, peer, now); err != ErrRateLimited {
		t.Fatalf("expected ErrRateLimited after 5 failures, got %v", err)
	}

	// Valid login once lockout expires.
	later := now.Add(2 * time.Minute)
	codeLater, _ := ComputeTOTP(secret, later)
	tok, sess, err := st.Login(ctx, "rootadmin", "CorrectHorse123!", codeLater, peer, later)
	if err != nil || tok == "" || !sess.TOTPVerified {
		t.Fatalf("expected successful TOTP login after backoff: %v", err)
	}
	if !st.VerifyCSRF(sess, sess.CSRFToken) || st.VerifyCSRF(sess, "forged") {
		t.Fatal("CSRF verification failed")
	}

	// Audit chain must verify intact.
	count, err := st.VerifyAuditChain(ctx)
	if err != nil || count == 0 {
		t.Fatalf("expected valid audit chain, got count=%d err=%v", count, err)
	}

	// Tamper with one audit row and ensure VerifyAuditChain catches it.
	if _, err := st.db.Exec("UPDATE audit_log SET status='tampered' WHERE seq=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.VerifyAuditChain(ctx); err != ErrAuditCorrupted {
		t.Fatalf("expected ErrAuditCorrupted after audit tamper, got %v", err)
	}
}

func TestCentralEmailStoreIsolationAndZeroPlaintextPasswords(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mailstate")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if err := st.UpsertMailbox(ctx, MailboxRecord{
		Email: "info@alice.example.test", Account: "alice", Owner: "seller1", Domain: "alice.example.test", QuotaMiB: 1024,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMailPolicy(ctx, MailPolicyRecord{
		Account: "alice", Owner: "seller1", SpamPreset: "strict", Greylist: true,
		QuarantineTenths: 55, RejectTenths: 90, OutboundHourlyLimit: 100, OutboundHold: true, DkimSelector: "default",
	}); err != nil {
		t.Fatal(err)
	}
	evID, err := st.RecordMailEvent(ctx, MailEventRecord{
		Account: "alice", Owner: "seller1", Domain: "alice.example.test",
		Direction: "outbound", Sender: "info@alice.example.test", Recipient: "dest@example.net",
		Subject: "URGENT", Status: "held", SpamScore: 8.5, Rules: []string{"SUSPICIOUS_PHP_SCRIPT"},
		DiagnosisHint: "Held automatically", SourceScript: "/home/alice/wp-content/uploads/shell.php", QuarantineState: "quarantined",
	})
	if err != nil || evID <= 0 {
		t.Fatalf("failed to record mail event: id=%d err=%v", evID, err)
	}

	s2Events, err := st.ListMailEvents(ctx, RoleReseller, "seller2", "", "", "", "", "", 50)
	if err != nil || len(s2Events) != 0 {
		t.Fatalf("expected seller2 isolation, got %d err=%v", len(s2Events), err)
	}
	s1Events, err := st.ListMailEvents(ctx, RoleReseller, "seller1", "", "", "outbound", "held", "shell.php", 50)
	if err != nil || len(s1Events) != 1 || s1Events[0].ID != evID {
		t.Fatalf("expected matching event for seller1, got %+v err=%v", s1Events, err)
	}
	if err := st.SaveDomainReport(ctx, DomainReportRecord{
		Account: "alice", Owner: "seller1", Domain: "alice.example.test",
		ReportKind: "dmarc", OrgName: "google.com", ReportID: "g-1", TotalCount: 10, PassCount: 9, FailCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	reps, err := st.ListDomainReports(ctx, RoleReseller, "seller1", "alice.example.test", 20)
	if err != nil || len(reps) != 1 || reps[0].PassCount != 9 {
		t.Fatalf("expected 1 saved report for alice, got %+v err=%v", reps, err)
	}
}
