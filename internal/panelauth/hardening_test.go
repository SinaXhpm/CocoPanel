package panelauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// oldPBKDF2SHA512 is the hand-written PBKDF2 shipped by earlier releases. It
// is kept here only to prove that the standard-library replacement accepts
// every hash those releases stored.
func oldPBKDF2SHA512(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		m := hmac.New(sha512.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	numBlocks := (keyLen + sha512.Size - 1) / sha512.Size
	var dk []byte
	var blockNum [4]byte
	for b := 1; b <= numBlocks; b++ {
		binary.BigEndian.PutUint32(blockNum[:], uint32(b))
		m := hmac.New(sha512.New, password)
		m.Write(salt)
		m.Write(blockNum[:])
		u := m.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func legacyHash(password string, salt []byte, iter int) string {
	dk := oldPBKDF2SHA512([]byte(password), salt, iter, 64)
	return fmt.Sprintf("$pbkdf2-sha512$i=%d$%s$%s", iter,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(dk))
}

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st, dir
}

func TestArgon2idHashing(t *testing.T) {
	h, err := HashPanelPassword("CorrectHorse123!")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("unexpected hash format %q", h)
	}
	if !VerifyPanelPassword("CorrectHorse123!", h) || VerifyPanelPassword("CorrectHorse123?", h) {
		t.Fatal("argon2id verification mismatch")
	}
	if NeedsRehash(h) {
		t.Fatal("fresh hash must not need a rehash")
	}
	// A tampered row must not make a login allocate gigabytes.
	if VerifyPanelPassword("CorrectHorse123!", strings.Replace(h, "m=19456", "m=4194304", 1)) {
		t.Fatal("out-of-range memory parameter must be refused")
	}
	if _, err := HashPanelPassword("short"); err == nil {
		t.Fatal("short password must be refused")
	}
}

func TestLegacyPBKDF2HashesStillVerify(t *testing.T) {
	for i, pw := range []string{"OldPassword!1", "pässwörd-ünïcode-123", strings.Repeat("x", 300)} {
		salt := []byte(fmt.Sprintf("salt-%02d-abcdefgh", i))
		h := legacyHash(pw, salt, 10000+i)
		if !VerifyPanelPassword(pw, h) {
			t.Fatalf("legacy hash %d no longer verifies", i)
		}
		if VerifyPanelPassword(pw+"x", h) || !NeedsRehash(h) {
			t.Fatalf("legacy hash %d: wrong password accepted or rehash not requested", i)
		}
	}
}

func TestLoginUpgradesLegacyHashAndRejectsReplayedCodes(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	secret, err := st.CreateUser(ctx, "ops", RoleAdmin, "root", "OldPassword!1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec("UPDATE users SET password_hash=? WHERE username='ops'",
		legacyHash("OldPassword!1", []byte("0123456789abcdef"), 210000)); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, _ := ComputeTOTP(secret, now)
	if err := st.EnableTOTP(ctx, "ops", code); err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddr("192.0.2.10")
	if _, _, err := st.Login(ctx, "ops", "OldPassword!1", code, peer, now); err != ErrTOTPRequired {
		t.Fatalf("enrollment code reused for login must be refused, got %v", err)
	}
	next, _ := ComputeTOTP(secret, now.Add(30*time.Second))
	_, sess, err := st.Login(ctx, "ops", "OldPassword!1", next, peer, now.Add(30*time.Second))
	if err != nil || !sess.TOTPVerified || sess.MFASetupRequired {
		t.Fatalf("login with fresh code failed: %v %+v", err, sess)
	}
	var stored string
	_ = st.db.QueryRow("SELECT password_hash FROM users WHERE username='ops'").Scan(&stored)
	if !strings.HasPrefix(stored, "$argon2id$") {
		t.Fatalf("legacy hash was not upgraded: %q", stored)
	}
	if _, _, err := st.Login(ctx, "ops", "OldPassword!1", next, peer, now.Add(31*time.Second)); err != ErrTOTPRequired {
		t.Fatalf("replayed login code must be refused, got %v", err)
	}
	if _, _, err := st.Login(ctx, "nobody", "whatever-password", "", peer, now); err != ErrUnauthorized {
		t.Fatalf("unknown user: %v", err)
	}
}

func TestTOTPSecretsAreSealedAndOldRowsMigrate(t *testing.T) {
	st, dir := openTestStore(t)
	ctx := context.Background()
	secret, err := st.CreateUser(ctx, "alice", RoleUser, "seller", "AlicePassword1!", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, "bob", RoleUser, "seller", "BobPassword1!", ""); err != nil {
		t.Fatal(err)
	}
	var raw string
	_ = st.db.QueryRow("SELECT totp_secret FROM users WHERE username='alice'").Scan(&raw)
	if !strings.HasPrefix(raw, sealedPrefix) || strings.Contains(raw, secret) {
		t.Fatalf("TOTP secret stored unsealed: %q", raw)
	}
	// A sealed value moved to another row cannot be opened there.
	if _, err := st.db.Exec("UPDATE users SET totp_secret=? WHERE username='bob'", raw); err != nil {
		t.Fatal(err)
	}
	code, _ := ComputeTOTP(secret, time.Now())
	if err := st.EnableTOTP(ctx, "bob", code); err == nil {
		t.Fatal("secret copied between users must not open")
	}
	// A row written by an older release in plain text is sealed on the next start.
	plain, _ := GenerateTOTPSecret()
	if _, err := st.db.Exec("UPDATE users SET totp_secret=? WHERE username='bob'", plain); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	_ = st2.db.QueryRow("SELECT totp_secret FROM users WHERE username='bob'").Scan(&raw)
	if !strings.HasPrefix(raw, sealedPrefix) {
		t.Fatalf("legacy secret was not sealed: %q", raw)
	}
	code, _ = ComputeTOTP(plain, time.Now())
	if err := st2.EnableTOTP(ctx, "bob", code); err != nil {
		t.Fatalf("migrated secret must still verify: %v", err)
	}
	info, err := os.Stat(filepath.Join(dir, secretKeyFile))
	if err != nil || (info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("key file missing or too open: %v", err)
	}
}

func TestSystemdCredentialKeyIsPreferred(t *testing.T) {
	creds := t.TempDir()
	key := strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(creds, secretsCredential), []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	st, dir := openTestStore(t)
	if _, err := os.Stat(filepath.Join(dir, secretKeyFile)); !os.IsNotExist(err) {
		t.Fatal("no key file may be written to the state directory when credentials are provided")
	}
	want, _ := hex.DecodeString(key)
	box, _ := newSecretBox(want)
	sealed, _ := box.seal("JBSWY3DPEHPK3PXP", totpAAD("x"))
	got, err := st.box.open(sealed, totpAAD("x"))
	if err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("store does not use the credential key: %v", err)
	}
	// The same database opened with another key is refused, so nothing gets
	// sealed with a key the service does not have.
	st.Close()
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("database opened with a different key: %v", err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", creds)
	if err := os.WriteFile(filepath.Join(creds, secretsCredential), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(filepath.Join(t.TempDir(), "other")); err == nil {
		t.Fatal("malformed credential key must be refused")
	}
}

func TestAdminsAndResellersMustSetUpTOTP(t *testing.T) {
	st, _ := openTestStore(t)
	ctx := context.Background()
	peer := netip.MustParseAddr("192.0.2.20")
	for _, role := range []string{RoleAdmin, RoleReseller} {
		name := "nomfa-" + role
		if _, err := st.CreateUser(ctx, name, role, name, "LongPassword1!", ""); err != nil {
			t.Fatal(err)
		}
		tok, sess, err := st.Login(ctx, name, "LongPassword1!", "", peer, time.Now())
		if err != nil || !sess.MFASetupRequired || sess.TOTPVerified {
			t.Fatalf("%s without TOTP must get a setup-only session: %v %+v", role, err, sess)
		}
		if err := st.MarkSessionVerified(ctx, tok); err != nil {
			t.Fatal(err)
		}
		if v, _ := st.ValidateSession(ctx, tok, time.Now()); v.MFASetupRequired {
			t.Fatalf("%s session not upgraded after enrollment", role)
		}
	}
	if _, err := st.CreateUser(ctx, "plainuser", RoleUser, "seller", "LongPassword1!", ""); err != nil {
		t.Fatal(err)
	}
	if _, sess, err := st.Login(ctx, "plainuser", "LongPassword1!", "", peer, time.Now()); err != nil || sess.MFASetupRequired {
		t.Fatalf("2FA stays optional for end users: %v %+v", err, sess)
	}
}
