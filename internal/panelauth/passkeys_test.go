package panelauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coco-panel/cocopanel/internal/panelauth/passkeytest"
)

var (
	keySite  = PasskeySite{Host: "panel.example.test", Origins: []string{"https://panel.example.test:2083", "https://panel.example.test:2087"}}
	homeAddr = netip.MustParseAddr("203.0.113.5")
)

const keyPassword = "Password-1234!"

type keyEnv struct {
	*testing.T
	st  *Store
	now time.Time
}

func newKeyEnv(t *testing.T) *keyEnv {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &keyEnv{T: t, st: st, now: time.Now()}
}

func (e *keyEnv) user(name, role string) {
	e.Helper()
	if _, err := e.st.CreateUser(context.Background(), name, role, "seller1", keyPassword, ""); err != nil {
		e.Fatal(err)
	}
}

func (e *keyEnv) add(d *passkeytest.Device, name string, site PasskeySite) (Passkey, error) {
	e.Helper()
	ask, ceremony, err := e.st.StartAddPasskey(context.Background(), name, site, e.now)
	if err != nil {
		return Passkey{}, err
	}
	answer, err := d.Create(ask)
	if err != nil {
		return Passkey{}, err
	}
	return e.st.AddPasskey(context.Background(), name, "Phone", site, ceremony, answer, e.now)
}

func (e *keyEnv) mustAdd(d *passkeytest.Device, name string) Passkey {
	e.Helper()
	p, err := e.add(d, name, keySite)
	if err != nil {
		e.Fatalf("add for %s: %v", name, err)
	}
	return p
}

func (e *keyEnv) login(d *passkeytest.Device) (string, Session, error) {
	e.Helper()
	return e.loginFrom(d, keySite, homeAddr)
}

func (e *keyEnv) loginFrom(d *passkeytest.Device, site PasskeySite, peer netip.Addr) (string, Session, error) {
	e.Helper()
	ask, ceremony, err := e.st.StartPasskeyLogin(site, e.now)
	if err != nil {
		e.Fatal(err)
	}
	answer, err := d.Get(ask)
	if err != nil {
		e.Fatal(err)
	}
	return e.st.PasskeyLogin(context.Background(), site, ceremony, answer, peer, e.now)
}

func (e *keyEnv) refused(err error, want error, status string) {
	e.Helper()
	if !errors.Is(err, want) {
		e.Fatalf("got %v, want %v", err, want)
	}
	if status == "" {
		return
	}
	var last string
	if err := e.st.db.QueryRow("SELECT status FROM audit_log WHERE action='login' ORDER BY seq DESC LIMIT 1").Scan(&last); err != nil || last != status {
		e.Fatalf("the audit log says %q, want %q (%v)", last, status, err)
	}
}

func device() *passkeytest.Device { return &passkeytest.Device{Origin: keySite.Origins[0]} }

func TestPasskeySignIn(t *testing.T) {
	e, ctx := newKeyEnv(t), context.Background()
	e.user("alice", RoleUser)
	e.user("boss", RoleAdmin)
	phone, bossPhone := device(), &passkeytest.Device{Origin: keySite.Origins[1], Counts: true}
	p := e.mustAdd(phone, "alice")
	e.mustAdd(bossPhone, "boss")
	if p.Name != "Phone" || p.Host != keySite.Host || p.CreatedAt != e.now.Unix() || p.LastUsedAt != 0 {
		t.Fatalf("added %+v", p)
	}

	e.now = e.now.Add(time.Hour)
	tok, sess, err := e.login(phone)
	if err != nil || sess.Username != "alice" || sess.Role != RoleUser || sess.MFASetupRequired || !sess.TOTPVerified || sess.Via != "" {
		t.Fatalf("sign-in: %+v %v", sess, err)
	}
	if got, err := e.st.ValidateSession(ctx, tok, e.now); err != nil || got.Username != "alice" || got.MFASetupRequired {
		t.Fatalf("the session: %+v %v", got, err)
	}
	// The device checked its owner, so an admin needs no code besides, and
	// one that counts its uses may sign in again and again.
	for range 3 {
		if _, sess, err = e.login(bossPhone); err != nil || sess.Username != "boss" || sess.MFASetupRequired {
			t.Fatalf("admin: %+v %v", sess, err)
		}
	}
	list, err := e.st.ListPasskeys(ctx, "alice")
	if err != nil || len(list) != 1 || list[0].LastUsedAt != e.now.Unix() || list[0].ID != p.ID {
		t.Fatalf("list %+v %v", list, err)
	}
	if u, err := e.st.GetUser(ctx, "alice"); err != nil || u.Passkeys != 1 {
		t.Fatalf("login %+v %v", u, err)
	}
	if _, err := e.st.VerifyAuditChain(ctx); err != nil {
		t.Fatal(err)
	}

	// Wrong passwords lock the password, not the passkey.
	for range 6 {
		_, _, _ = e.st.Login(ctx, "alice", "wrong", "", homeAddr, e.now)
	}
	if _, _, err := e.st.Login(ctx, "alice", keyPassword, "", homeAddr, e.now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("not locked: %v", err)
	}
	if _, _, err := e.login(phone); err != nil {
		t.Fatalf("a locked password stopped the passkey: %v", err)
	}
	if _, _, err := e.st.Login(ctx, "alice", keyPassword, "", homeAddr, e.now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("the passkey reset the count of wrong passwords: %v", err)
	}
}

func TestPasskeySignInRefusals(t *testing.T) {
	e, ctx := newKeyEnv(t), context.Background()
	e.user("alice", RoleUser)
	phone := device()
	e.mustAdd(phone, "alice")
	db := e.st.db

	// The same answer twice.
	ask, ceremony, err := e.st.StartPasskeyLogin(keySite, e.now)
	if err != nil {
		t.Fatal(err)
	}
	answer, _ := phone.Get(ask)
	try := func(ceremony string, answer []byte, now time.Time) error {
		_, _, err := e.st.PasskeyLogin(ctx, keySite, ceremony, answer, homeAddr, now)
		return err
	}
	if err := try(ceremony, answer, e.now); err != nil {
		t.Fatal(err)
	}
	e.refused(try(ceremony, answer, e.now), ErrPasskeyRefused, "denied-passkey-replay")

	// An answer to another challenge, one too late, and garbage.
	_, other, _ := e.st.StartPasskeyLogin(keySite, e.now)
	e.refused(try(other, answer, e.now), ErrPasskeyRefused, "denied-passkey")
	ask, late, _ := e.st.StartPasskeyLogin(keySite, e.now)
	answer, _ = phone.Get(ask)
	e.refused(try(late, answer, e.now.Add(passkeyTTL)), ErrPasskeyExpired, "")
	for _, junk := range []string{"", "null", "{}", `{"id":"AA","rawId":"AA","type":"public-key","response":{}}`} {
		if err := try(late, []byte(junk), e.now); !errors.Is(err, ErrPasskeyRefused) {
			t.Fatalf("%q: %v", junk, err)
		}
	}

	// A challenge the panel did not seal, though it knows such values from
	// before sealing, and one it sealed for something else.
	plain, err := e.st.box.open(late, passkeySignInAAD)
	if err != nil {
		t.Fatal(err)
	}
	e.refused(try(plain, answer, e.now), ErrPasskeyExpired, "")
	_, adding, err := e.st.StartAddPasskey(ctx, "alice", keySite, e.now)
	if err != nil {
		t.Fatal(err)
	}
	e.refused(try(adding, answer, e.now), ErrPasskeyExpired, "")
	if err := try(late, answer, e.now); err != nil {
		t.Fatalf("the refusals spent the challenge: %v", err)
	}

	// A changed signature.
	var m map[string]any
	ask, ceremony, _ = e.st.StartPasskeyLogin(keySite, e.now)
	answer, _ = phone.Get(ask)
	_ = json.Unmarshal(answer, &m)
	resp := m["response"].(map[string]any)
	sig, _ := base64.RawURLEncoding.DecodeString(resp["signature"].(string))
	sig[len(sig)-1] ^= 1
	resp["signature"] = base64.RawURLEncoding.EncodeToString(sig)
	bad, _ := json.Marshal(m)
	e.refused(try(ceremony, bad, e.now), ErrPasskeyRefused, "denied-passkey")

	// Pages that are not the panel: another site, a customer's program on
	// the same host, and a site under the panel's name.
	for _, origin := range []string{"https://evil.example.test", "https://panel.example.test", "https://panel.example.test:3000",
		"http://panel.example.test:2083", "https://alice.panel.example.test:2083"} {
		phone.Origin = origin
		_, _, err := e.login(phone)
		e.refused(err, ErrPasskeyRefused, "denied-passkey")
	}
	phone.Origin = keySite.Origins[0]

	// No fingerprint, face or PIN.
	phone.SkipUserCheck = true
	_, _, err = e.login(phone)
	e.refused(err, ErrPasskeyRefused, "denied-passkey")
	if _, err := e.add(&passkeytest.Device{Origin: phone.Origin, SkipUserCheck: true}, "alice", keySite); !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("added without a user check: %v", err)
	}
	phone.SkipUserCheck = false

	// The panel under another name does not know the passkey.
	elsewhere := PasskeySite{Host: "other.example.test", Origins: []string{"https://other.example.test:2083"}}
	_, _, err = e.loginFrom(phone, elsewhere, homeAddr)
	e.refused(err, ErrPasskeyRefused, "denied-unknown")

	// Another handle than the login's.
	handle := phone.Keys[0].User
	phone.Keys[0].User = bytes.Repeat([]byte{7}, 32)
	_, _, err = e.login(phone)
	e.refused(err, ErrPasskeyRefused, "denied-passkey")
	phone.Keys[0].User = handle

	// The login's allowed addresses, and its account's suspension.
	if err := e.st.SetAllowCIDR(ctx, "alice", "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.login(phone); err != nil {
		t.Fatalf("from an allowed address: %v", err)
	}
	_, _, err = e.loginFrom(phone, keySite, netip.MustParseAddr("192.0.2.1"))
	e.refused(err, ErrPasskeyRefused, "denied-cidr")
	if err := e.st.UpsertManagedAccount(ctx, ManagedAccount{Account: "alice", Owner: "seller1", Domain: "alice.example.test", Suspended: true, Domains: "[]"}); err != nil {
		t.Fatal(err)
	}
	_, _, err = e.login(phone)
	e.refused(err, ErrAccountSuspended, "denied-suspended")
	if _, err := db.Exec("UPDATE managed_accounts SET suspended=0"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.login(phone); err != nil {
		t.Fatalf("after the suspension: %v", err)
	}
}

// A copy of a security key's passkey shows when both are used.
func TestPasskeyCopy(t *testing.T) {
	e := newKeyEnv(t)
	e.user("alice", RoleUser)
	key := device()
	key.Counts = true
	e.mustAdd(key, "alice")
	if _, _, err := e.login(key); err != nil {
		t.Fatal(err)
	}
	stolen := *key.Keys[0]
	copied := &passkeytest.Device{Origin: key.Origin, Counts: true, Keys: []*passkeytest.Key{&stolen}}
	if _, _, err := e.login(copied); err != nil {
		t.Fatal(err)
	}
	_, _, err := e.login(key)
	e.refused(err, ErrPasskeyRefused, "denied-passkey-copy")
}

// Whoever can write to the database, but has not the panel's key, cannot
// give a login another passkey.
func TestPasskeyRecordsAreBound(t *testing.T) {
	e, ctx := newKeyEnv(t), context.Background()
	e.user("alice", RoleUser)
	e.user("boss", RoleAdmin)
	mine, boss := device(), device()
	p := e.mustAdd(mine, "alice")
	q := e.mustAdd(boss, "boss")
	db := e.st.db
	var record string
	if err := db.QueryRow("SELECT record FROM passkeys WHERE id=?", p.ID).Scan(&record); err != nil || !strings.HasPrefix(record, sealedPrefix) {
		t.Fatalf("the record is not sealed: %v", err)
	}
	bossHandle := boss.Keys[0].User

	// Alice's passkey moved to the admin, by hand.
	if _, err := db.Exec("UPDATE passkeys SET username='boss' WHERE id=?", p.ID); err != nil {
		t.Fatal(err)
	}
	mine.Keys[0].User = bossHandle
	_, _, err := e.login(mine)
	e.refused(err, ErrPasskeyRefused, "denied-passkey")
	if _, err := db.Exec("DELETE FROM passkeys WHERE id=?", p.ID); err != nil {
		t.Fatal(err)
	}

	// Alice's record under the ID of the admin's passkey, sealed or not.
	plain, err := e.st.box.open(record, passkeyAAD("alice", keySite.Host, mine.Keys[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	mine.Keys[0].ID = boss.Keys[0].ID
	for _, r := range []string{record, plain} {
		if _, err := db.Exec("UPDATE passkeys SET record=? WHERE id=?", r, q.ID); err != nil {
			t.Fatal(err)
		}
		_, _, err := e.login(mine)
		e.refused(err, ErrPasskeyRefused, "denied-passkey")
	}
	if list, err := e.st.ListPasskeys(ctx, "boss"); err != nil || len(list) != 1 {
		t.Fatalf("list %+v %v", list, err)
	}
}

func TestAddPasskeyRefusals(t *testing.T) {
	e, ctx := newKeyEnv(t), context.Background()
	e.user("alice", RoleUser)
	e.user("boss", RoleAdmin)
	phone := device()

	for _, host := range []string{"", "203.0.113.9", "2001:db8::1", "panel.example.test:2083", "a b"} {
		site := PasskeySite{Host: host, Origins: []string{"https://" + host + ":2083"}}
		if _, _, err := e.st.StartAddPasskey(ctx, "alice", site, e.now); !errors.Is(err, ErrPasskeyHost) {
			t.Errorf("host %q: %v", host, err)
		}
		if _, _, err := e.st.StartPasskeyLogin(site, e.now); !errors.Is(err, ErrPasskeyHost) {
			t.Errorf("sign-in at host %q: %v", host, err)
		}
	}
	if _, _, err := e.st.StartAddPasskey(ctx, "nobody", keySite, e.now); !errors.Is(err, ErrUnknownUser) {
		t.Fatalf("unknown login: %v", err)
	}

	ask, ceremony, err := e.st.StartAddPasskey(ctx, "alice", keySite, e.now)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := phone.Create(ask)
	if err != nil {
		t.Fatal(err)
	}
	add := func(login, name, ceremony string, now time.Time) error {
		_, err := e.st.AddPasskey(ctx, login, name, keySite, ceremony, answer, now)
		return err
	}
	// Somebody else's challenge would give an admin one's own passkey.
	if err := add("boss", "Phone", ceremony, e.now); !errors.Is(err, ErrPasskeyExpired) {
		t.Fatalf("another login's challenge: %v", err)
	}
	for _, name := range []string{"", " Phone", "a\nb", "<b>", strings.Repeat("a", 65)} {
		if err := add("alice", name, ceremony, e.now); !errors.Is(err, ErrPasskeyName) {
			t.Fatalf("name %q: %v", name, err)
		}
	}
	if err := add("alice", "Phone", ceremony, e.now.Add(passkeyTTL)); !errors.Is(err, ErrPasskeyExpired) {
		t.Fatalf("late: %v", err)
	}
	if err := add("alice", "Phone", ceremony, e.now); err != nil {
		t.Fatal(err)
	}
	if err := add("alice", "Phone", ceremony, e.now); !errors.Is(err, ErrPasskeyExpired) {
		t.Fatalf("the same challenge twice: %v", err)
	}
	// The device knows that it has one.
	if _, err := e.add(phone, "alice", keySite); err == nil || !strings.Contains(err.Error(), "InvalidStateError") {
		t.Fatalf("a second one on the device: %v", err)
	}
	// Made for a page that is not the panel.
	if _, err := e.add(&passkeytest.Device{Origin: "https://panel.example.test:3000"}, "alice", keySite); !errors.Is(err, ErrPasskeyRefused) {
		t.Fatalf("another page: %v", err)
	}

	for i := 1; i < MaxPasskeys; i++ {
		e.mustAdd(device(), "alice")
	}
	if _, err := e.add(device(), "alice", keySite); !errors.Is(err, ErrPasskeyLimit) {
		t.Fatalf("one too many: %v", err)
	}
	if _, err := e.add(device(), "boss", keySite); err != nil {
		t.Fatalf("another login's limit: %v", err)
	}
}

func TestPasskeysGoWithTheLogin(t *testing.T) {
	e, ctx := newKeyEnv(t), context.Background()
	e.user("alice", RoleUser)
	e.user("bob", RoleUser)
	phone, bobs := device(), device()
	p, b := e.mustAdd(phone, "alice"), e.mustAdd(bobs, "bob")

	// Only one's own.
	for _, err := range []error{e.st.DeletePasskey(ctx, "bob", p.ID), e.st.RenamePasskey(ctx, "bob", p.ID, "Mine")} {
		if !errors.Is(err, ErrUnknownPasskey) {
			t.Fatalf("another login's passkey: %v", err)
		}
	}
	if err := e.st.RenamePasskey(ctx, "alice", p.ID, "Old phone"); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.st.ListPasskeys(ctx, "alice"); len(list) != 1 || list[0].Name != "Old phone" {
		t.Fatalf("renamed: %+v", list)
	}
	if err := e.st.DeletePasskey(ctx, "alice", p.ID); err != nil {
		t.Fatal(err)
	}
	_, _, err := e.login(phone)
	e.refused(err, ErrPasskeyRefused, "denied-unknown")

	// A new password keeps them; a 2FA reset, for a lost phone, does not.
	phone = device()
	e.mustAdd(phone, "alice")
	if err := e.st.SetUserPassword(ctx, "alice", "Another-1234!", ""); err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.login(phone)
	if err != nil {
		t.Fatalf("after a new password: %v", err)
	}
	if err := e.st.ResetTOTP(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.ValidateSession(ctx, tok, e.now); err == nil {
		t.Fatal("the 2FA reset left a session")
	}
	_, _, err = e.login(phone)
	e.refused(err, ErrPasskeyRefused, "denied-unknown")
	if err := e.st.ResetTOTP(ctx, "nobody"); !errors.Is(err, ErrUnknownUser) {
		t.Fatalf("2FA reset of nobody: %v", err)
	}

	// Deleted and made again, the name is another login to every device.
	phone = device()
	e.mustAdd(phone, "alice")
	old := phone.Keys[0].User
	if err := e.st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	e.user("alice", RoleUser)
	_, _, err = e.login(phone)
	e.refused(err, ErrPasskeyRefused, "denied-unknown")
	fresh := device()
	e.mustAdd(fresh, "alice")
	if bytes.Equal(fresh.Keys[0].User, old) || len(old) != 32 {
		t.Fatal("the new login has the old one's handle")
	}
	if _, sess, err := e.login(bobs); err != nil || sess.Username != "bob" {
		t.Fatalf("bob: %+v %v", sess, err)
	}
	if list, err := e.st.ListPasskeys(ctx, "bob"); err != nil || len(list) != 1 || list[0].ID != b.ID {
		t.Fatalf("bob's: %+v %v", list, err)
	}
}

// Asking for challenges stores nothing, and used ones do not pile up.
func TestPasskeyChallengesDoNotPileUp(t *testing.T) {
	e := newKeyEnv(t)
	e.user("alice", RoleUser)
	phone := device()
	e.mustAdd(phone, "alice")
	spent := func() (n int) {
		if err := e.st.db.QueryRow("SELECT COUNT(*) FROM passkey_spent").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := spent()
	for range 50 {
		if _, _, err := e.st.StartPasskeyLogin(keySite, e.now); err != nil {
			t.Fatal(err)
		}
	}
	phone.SkipUserCheck = true
	_, _, _ = e.login(phone)
	if got := spent(); got != before {
		t.Fatalf("%d challenges kept, before %d", got, before)
	}
	phone.SkipUserCheck = false
	for i := range 3 {
		e.now = e.now.Add(passkeyTTL + time.Second)
		if _, _, err := e.login(phone); err != nil {
			t.Fatal(fmt.Errorf("sign-in %d: %w", i, err))
		}
	}
	if got := spent(); got != 1 {
		t.Fatalf("%d challenges kept after the others expired", got)
	}
}
