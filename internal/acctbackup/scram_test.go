package acctbackup

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
)

// rfcSecret is the secret PostgreSQL keeps for the password "pencil" with
// the salt and rounds of RFC 7677's example.
const rfcSecret = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU="

// scramParts splits a PostgreSQL SCRAM-SHA-256 secret into its rounds,
// salt, StoredKey and ServerKey.
func scramParts(t *testing.T, secret string) (rounds int, salt, stored, server []byte) {
	t.Helper()
	rest, ok := strings.CutPrefix(secret, "SCRAM-SHA-256$")
	r, rest, ok2 := strings.Cut(rest, ":")
	s, keys, ok3 := strings.Cut(rest, "$")
	st, sv, ok4 := strings.Cut(keys, ":")
	if !ok || !ok2 || !ok3 || !ok4 {
		t.Fatalf("not a SCRAM-SHA-256 secret: %q", secret)
	}
	rounds, err := strconv.Atoi(r)
	if err != nil {
		t.Fatalf("rounds of %q: %v", secret, err)
	}
	var parts [3][]byte
	for i, b := range []string{s, st, sv} {
		if parts[i], err = base64.StdEncoding.DecodeString(b); err != nil {
			t.Fatalf("Base64 in %q: %v", secret, err)
		}
	}
	return rounds, parts[0], parts[1], parts[2]
}

// scramOf reports whether secret was made from password pw.
func scramOf(t *testing.T, secret, pw string) bool {
	t.Helper()
	rounds, salt, _, _ := scramParts(t, secret)
	return pgSCRAMSecret(pw, salt, rounds) == secret
}

// The example exchange of RFC 7677, section 3 (user "user", password
// "pencil"): a server that keeps the secret made from the RFC's salt and
// rounds accepts the client's proof and answers with the RFC's signature.
func TestPGSCRAMSecretRFC7677(t *testing.T) {
	const (
		clientFirstBare = "n=user,r=rOprNGfwEbeRWgbNEkqO"
		serverFirst     = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
		clientFinalBare = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
		proof           = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
		signature       = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
	)
	salt, err := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	if err != nil {
		t.Fatal(err)
	}
	secret := pgSCRAMSecret("pencil", salt, 4096)
	rounds, gotSalt, stored, server := scramParts(t, secret)
	if secret != rfcSecret || rounds != 4096 || !bytes.Equal(gotSalt, salt) || len(stored) != sha256.Size || len(server) != sha256.Size {
		t.Fatalf("secret %q", secret)
	}
	auth := []byte(clientFirstBare + "," + serverFirst + "," + clientFinalBare)
	mac := func(key []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(auth)
		return m.Sum(nil)
	}
	if got := base64.StdEncoding.EncodeToString(mac(server)); got != signature {
		t.Fatalf("server signature %s, want %s", got, signature)
	}
	// The server's check: ClientKey = proof XOR HMAC(StoredKey, AuthMessage),
	// and SHA-256(ClientKey) must be StoredKey.
	p, err := base64.StdEncoding.DecodeString(proof)
	if err != nil {
		t.Fatal(err)
	}
	clientKey := mac(stored)
	for i := range clientKey {
		clientKey[i] ^= p[i]
	}
	if sum := sha256.Sum256(clientKey); !bytes.Equal(sum[:], stored) {
		t.Fatal("the RFC's client proof does not match the StoredKey")
	}
	if scramOf(t, secret, "pencil!") {
		t.Fatal("another password matches")
	}
}

// Plain passwords get a secret with PostgreSQL's defaults and a new salt
// each time; passwords PostgreSQL would treat differently get none.
func TestHasherSCRAM(t *testing.T) {
	var h hasher
	a, b := h.scram("db-secret"), h.scram("db-secret")
	if a == b || !scramOf(t, a, "db-secret") || !scramOf(t, b, "db-secret") || h.n != 2 {
		t.Fatalf("secrets %q %q (n %d)", a, b, h.n)
	}
	rounds, salt, _, _ := scramParts(t, a)
	if rounds != 4096 || len(salt) != 16 {
		t.Fatalf("rounds %d, salt %d bytes", rounds, len(salt))
	}
	long := strings.Repeat("x", 1024)
	if s := h.scram(long); !scramOf(t, s, long) {
		t.Fatal("a 1024-byte password got no secret")
	}
	// Not ASCII (SASLprep would change it first), too long for PostgreSQL,
	// empty, or with a NUL that no client can send.
	for _, pw := range []string{"pässwort", "\xff\xfe", long + "x", "", "a\x00b"} {
		if s := h.scram(pw); s != "" {
			t.Fatalf("%q got a secret: %s", pw, s)
		}
	}
	full := hasher{n: maxPlainHashes}
	if full.scram("db-secret") != "" {
		t.Fatal("the limit on plain passwords does not count SCRAM secrets")
	}
}
