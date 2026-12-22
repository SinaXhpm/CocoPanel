package panelauth

import (
	"crypto/subtle"
	"strconv"
	"strings"

	"github.com/coco-panel/cocopanel/internal/agentclient"
)

// Accounts, mailboxes and FTP accounts moved from another server bring their
// passwords as SHA-512 crypt hashes ("$6$", as in /etc/shadow and Dovecot).
// A panel login may start with such a hash, so they sign in with the
// password they had. The first sign-in replaces it with Argon2id
// (NeedsRehash).

// maxCryptRounds bounds the hashes a login takes: every try costs the
// rounds, and a backup chooses them. glibc's default is 5000.
const maxCryptRounds = 500_000

// parseSHA512Crypt reads "$6$[rounds=N$]salt$hash", also with Dovecot's
// "{SHA512-CRYPT}" in front, as glibc does: a longer salt counts with its
// first 16 characters, and rounds are at least 1000.
func parseSHA512Crypt(encoded string) (salt string, rounds int, sum string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimPrefix(encoded, "{SHA512-CRYPT}"), "$6$")
	if !found {
		return "", 0, "", false
	}
	rounds = 5000
	if r, after, cut := strings.Cut(rest, "$"); cut && strings.HasPrefix(r, "rounds=") {
		n, err := strconv.Atoi(strings.TrimPrefix(r, "rounds="))
		if err != nil || n < 1 || n > maxCryptRounds {
			return "", 0, "", false
		}
		rounds, rest = max(n, 1000), after
	}
	salt, sum, found = strings.Cut(rest, "$")
	if !found || salt == "" || len(sum) != 86 || strings.ContainsAny(salt+sum, "$:\x00\n\r") {
		return "", 0, "", false
	}
	return salt[:min(len(salt), 16)], rounds, sum, true
}

// IsSHA512Crypt tells whether a login may start with this hash.
func IsSHA512Crypt(encoded string) bool {
	_, _, _, ok := parseSHA512Crypt(encoded)
	return ok
}

func verifySHA512Crypt(password, encoded string) bool {
	salt, rounds, sum, ok := parseSHA512Crypt(encoded)
	if !ok {
		return false
	}
	got := withHashSlot(func() string {
		h, err := agentclient.SHA512Crypt(password, salt, rounds)
		if err != nil {
			return ""
		}
		return h[strings.LastIndexByte(h, '$')+1:]
	})
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(sum)) == 1
}
