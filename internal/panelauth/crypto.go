// Package panelauth implements unprivileged panel users, Argon2id passwords,
// RFC 6238 TOTP 2FA, login rate limiting, CSRF protection, secrets sealed at
// rest, and tamper-evident audit logs.
package panelauth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2id at OWASP's baseline: 19 MiB, 2 passes, 1 lane.
	argonMemoryKiB = 19 * 1024
	argonTime      = 2
	argonThreads   = 1
	argonSaltBytes = 16
	argonKeyBytes  = 32
	// Upper bounds accepted from stored hashes, so a tampered row cannot
	// make one login allocate gigabytes.
	argonMaxMemoryKiB = 256 * 1024
	argonMaxTime      = 10
	argonMaxThreads   = 8
	totpPeriodSecs    = 30
)

// hashSlots limits concurrent password hashing. Logins happen before
// authentication, so without a limit a flood could exhaust memory.
var hashSlots = make(chan struct{}, 4)

func withHashSlot[T any](f func() T) T {
	hashSlots <- struct{}{}
	defer func() { <-hashSlots }()
	return f()
}

func RandomToken(numBytes int) (string, error) {
	if numBytes < 16 || numBytes > 64 {
		return "", errors.New("token size out of bounds")
	}
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func DigestToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

func validPanelPassword(password string) bool {
	return len(password) >= 8 && len(password) <= 512 && !strings.ContainsRune(password, '\x00')
}

// HashPanelPassword hashes a panel login secret with Argon2id and returns a
// PHC string: $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>.
func HashPanelPassword(password string) (string, error) {
	if !validPanelPassword(password) {
		return "", errors.New("panel password must be 8..=512 bytes without NUL")
	}
	salt := make([]byte, argonSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := withHashSlot(func() []byte {
		return argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyBytes)
	})
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemoryKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

type argonParams struct {
	memory, time uint32
	threads      uint8
	salt, key    []byte
}

func parseArgon2id(encoded string) (argonParams, bool) {
	var p argonParams
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return p, false
	}
	var m, t, th uint64
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return p, false
		}
		switch k {
		case "m":
			m = n
		case "t":
			t = n
		case "p":
			th = n
		default:
			return p, false
		}
	}
	if m < 8*1024 || m > argonMaxMemoryKiB || t < 1 || t > argonMaxTime || th < 1 || th > argonMaxThreads {
		return p, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return p, false
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return p, false
	}
	return argonParams{memory: uint32(m), time: uint32(t), threads: uint8(th), salt: salt, key: key}, true
}

// VerifyPanelPassword checks a password against an Argon2id hash, or against
// a legacy PBKDF2-SHA512 hash from older releases. Comparison is constant time.
func VerifyPanelPassword(password, encoded string) bool {
	if password == "" || len(password) > 512 {
		return false
	}
	if p, ok := parseArgon2id(encoded); ok {
		got := withHashSlot(func() []byte {
			return argon2.IDKey([]byte(password), p.salt, p.time, p.memory, p.threads, uint32(len(p.key)))
		})
		return subtle.ConstantTimeCompare(got, p.key) == 1
	}
	if strings.HasPrefix(encoded, "$6$") || strings.HasPrefix(encoded, "{SHA512-CRYPT}") {
		return verifySHA512Crypt(password, encoded)
	}
	return verifyLegacyPBKDF2(password, encoded)
}

// NeedsRehash reports whether a stored hash should be replaced at the next
// successful login (legacy PBKDF2, or Argon2id below current parameters).
func NeedsRehash(encoded string) bool {
	p, ok := parseArgon2id(encoded)
	return !ok || p.memory < argonMemoryKiB || p.time < argonTime || len(p.key) < argonKeyBytes
}

// verifyLegacyPBKDF2 verifies "$pbkdf2-sha512$i=N$salt$key" hashes with the
// standard library's PBKDF2.
func verifyLegacyPBKDF2(password, encoded string) bool {
	if !strings.HasPrefix(encoded, "$pbkdf2-sha512$i=") {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 {
		return false
	}
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iter < 10000 || iter > 2000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) < 32 || len(expected) > 128 {
		return false
	}
	var got []byte
	withHashSlot(func() struct{} {
		got, err = pbkdf2.Key(sha512.New, password, salt, iter, len(expected))
		return struct{}{}
	})
	return err == nil && subtle.ConstantTimeCompare(got, expected) == 1
}

var (
	dummyOnce sync.Once
	dummyHash string
)

// burnPasswordCheck spends the same time as a real check, so an unknown
// username cannot be told apart from a wrong password by timing.
func burnPasswordCheck(password string) {
	dummyOnce.Do(func() {
		h, err := HashPanelPassword("not-a-real-password-for-timing")
		if err == nil {
			dummyHash = h
		}
	})
	if dummyHash != "" {
		_ = VerifyPanelPassword(password, dummyHash)
	}
}

// GenerateTOTPSecret generates a 160-bit Base32 RFC 6238 secret.
func GenerateTOTPSecret() (string, error) {
	var raw [20]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]), nil
}

// TOTPURI builds an otpauth:// URI for authenticator apps.
// A colon would end the issuer early, and some apps show a + for a space.
func TOTPURI(issuer, account, secret string) string {
	issuer = strings.Join(strings.Fields(strings.ReplaceAll(issuer, ":", " ")), " ")
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// ComputeTOTP computes a 6-digit RFC 6238 code at `at`.
func ComputeTOTP(secret string, at time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil || len(key) < 10 {
		return "", errors.New("invalid TOTP secret")
	}
	counter := uint64(at.Unix() / totpPeriodSecs)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)
	return fmt.Sprintf("%06d", binCode%1000000), nil
}

// VerifyTOTP validates a 6-digit code within +/- 1 time window (30s) in constant time.
func VerifyTOTP(secret, code string, now time.Time) bool {
	_, ok := MatchTOTP(secret, code, now)
	return ok
}

// MatchTOTP validates a code within +/- 1 window and returns the time step it
// belongs to. Callers store the step and reject codes at or before it, so a
// code cannot be used twice.
func MatchTOTP(secret, code string, now time.Time) (int64, bool) {
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 {
		return 0, false
	}
	var matched int64
	found := 0
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		at := now.Add(delta)
		expected, err := ComputeTOTP(secret, at)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 && found == 0 {
			matched = at.Unix() / totpPeriodSecs
			found = 1
		}
	}
	return matched, found == 1
}
