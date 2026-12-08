// Package panelauth implements unprivileged panel users, PBKDF2-SHA512 passwords,
// RFC 6238 TOTP 2FA, login rate limiting, CSRF protection, and tamper-evident audit logs.
package panelauth

import (
	"crypto/hmac"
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
	"time"
)

const (
	pbkdf2Iterations = 210000
	pbkdf2SaltBytes  = 16
	pbkdf2KeyBytes   = 64
	totpPeriodSecs   = 30
)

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

// pbkdf2SHA512 implements RFC 8018 PBKDF2 with HMAC-SHA512 using stdlib only.
func pbkdf2SHA512(password, salt []byte, iter, keyLen int) []byte {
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

// HashPanelPassword hashes a panel login secret with PBKDF2-HMAC-SHA512 (210k iterations).
func HashPanelPassword(password string) (string, error) {
	if len(password) < 8 || len(password) > 512 || strings.ContainsRune(password, '\x00') {
		return "", errors.New("panel password must be 8..=512 bytes without NUL")
	}
	salt := make([]byte, pbkdf2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA512([]byte(password), salt, pbkdf2Iterations, pbkdf2KeyBytes)
	return fmt.Sprintf(
		"$pbkdf2-sha512$i=%d$%s$%s",
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPanelPassword verifies a candidate password against an encoded PBKDF2-SHA512 string in constant time.
func VerifyPanelPassword(password, encoded string) bool {
	if password == "" || !strings.HasPrefix(encoded, "$pbkdf2-sha512$i=") {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 {
		return false
	}
	iterStr := strings.TrimPrefix(parts[2], "i=")
	iter, err := strconv.Atoi(iterStr)
	if err != nil || iter < 10000 || iter > 2000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	expectedDK, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expectedDK) < 32 || len(expectedDK) > 128 {
		return false
	}
	actualDK := pbkdf2SHA512([]byte(password), salt, iter, len(expectedDK))
	return subtle.ConstantTimeCompare(actualDK, expectedDK) == 1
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
func TOTPURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer + ":" + account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + label + "?" + q.Encode()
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
	trimmed := strings.TrimSpace(code)
	if len(trimmed) != 6 {
		return false
	}
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		expected, err := ComputeTOTP(secret, now.Add(delta))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}
