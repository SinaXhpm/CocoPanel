package agentclient

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"strings"
)

const (
	cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	defaultRounds = 10000
	minRounds     = 1000
	maxRounds     = 999999999
)

// HashPasswordSHA512 hashes a plaintext credential into a glibc-compatible `$6$rounds=...$`
// crypt shadow hash using CSPRNG salt and Go stdlib SHA-512. Plaintext never hits disk.
func HashPasswordSHA512(password string) (string, error) {
	if len(password) == 0 || len(password) > 512 || strings.ContainsRune(password, '\x00') {
		return "", errors.New("invalid password length or control bytes")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	var saltBuf [16]byte
	for i, b := range raw {
		saltBuf[i] = cryptAlphabet[int(b)%len(cryptAlphabet)]
	}
	return SHA512Crypt(password, string(saltBuf[:]), defaultRounds)
}

// SHA512Crypt computes the Ulrich Drepper SHA-512 modular crypt hash ($6$).
func SHA512Crypt(password, salt string, rounds int) (string, error) {
	if len(password) == 0 || len(password) > 512 || strings.ContainsRune(password, '\x00') {
		return "", errors.New("invalid password input")
	}
	if len(salt) == 0 || len(salt) > 16 || strings.ContainsAny(salt, "$\x00:\n\r") {
		return "", errors.New("invalid SHA-512 crypt salt")
	}
	if rounds < minRounds {
		rounds = minRounds
	} else if rounds > maxRounds {
		rounds = maxRounds
	}

	key := []byte(password)
	saltBytes := []byte(salt)
	keyLen := len(key)
	saltLen := len(saltBytes)

	// Step 4-8: Alternate digest B = SHA512(key + salt + key)
	hB := sha512.New()
	hB.Write(key)
	hB.Write(saltBytes)
	hB.Write(key)
	digestB := hB.Sum(nil)

	// Step 1-3, 9-12: Primary digest A
	hA := sha512.New()
	hA.Write(key)
	hA.Write(saltBytes)

	for rem := keyLen; rem > 64; rem -= 64 {
		hA.Write(digestB)
	}
	hA.Write(digestB[:keyLen%64])

	for cnt := keyLen; cnt > 0; cnt >>= 1 {
		if (cnt & 1) != 0 {
			hA.Write(digestB)
		} else {
			hA.Write(key)
		}
	}
	altResult := hA.Sum(nil)

	// Step 13-16: Key byte sequence P
	hDP := sha512.New()
	for i := 0; i < keyLen; i++ {
		hDP.Write(key)
	}
	dpDigest := hDP.Sum(nil)
	pBytes := make([]byte, 0, keyLen)
	for rem := keyLen; rem > 64; rem -= 64 {
		pBytes = append(pBytes, dpDigest...)
	}
	pBytes = append(pBytes, dpDigest[:keyLen%64]...)

	// Step 17-20: Salt byte sequence S
	hDS := sha512.New()
	for i := 0; i < 16+int(altResult[0]); i++ {
		hDS.Write(saltBytes)
	}
	dsDigest := hDS.Sum(nil)
	sBytes := make([]byte, 0, saltLen)
	for rem := saltLen; rem > 64; rem -= 64 {
		sBytes = append(sBytes, dsDigest...)
	}
	sBytes = append(sBytes, dsDigest[:saltLen%64]...)

	// Step 21: Main digest stretching loop
	hC := sha512.New()
	for r := 0; r < rounds; r++ {
		hC.Reset()
		if (r & 1) != 0 {
			hC.Write(pBytes)
		} else {
			hC.Write(altResult)
		}
		if r%3 != 0 {
			hC.Write(sBytes)
		}
		if r%7 != 0 {
			hC.Write(pBytes)
		}
		if (r & 1) != 0 {
			hC.Write(altResult)
		} else {
			hC.Write(pBytes)
		}
		altResult = hC.Sum(altResult[:0])
	}

	var encoded strings.Builder
	encoded.Grow(86)
	b64Triplet(&encoded, altResult[0], altResult[21], altResult[42], 4)
	b64Triplet(&encoded, altResult[22], altResult[43], altResult[1], 4)
	b64Triplet(&encoded, altResult[44], altResult[2], altResult[23], 4)
	b64Triplet(&encoded, altResult[3], altResult[24], altResult[45], 4)
	b64Triplet(&encoded, altResult[25], altResult[46], altResult[4], 4)
	b64Triplet(&encoded, altResult[47], altResult[5], altResult[26], 4)
	b64Triplet(&encoded, altResult[6], altResult[27], altResult[48], 4)
	b64Triplet(&encoded, altResult[28], altResult[49], altResult[7], 4)
	b64Triplet(&encoded, altResult[50], altResult[8], altResult[29], 4)
	b64Triplet(&encoded, altResult[9], altResult[30], altResult[51], 4)
	b64Triplet(&encoded, altResult[31], altResult[52], altResult[10], 4)
	b64Triplet(&encoded, altResult[53], altResult[11], altResult[32], 4)
	b64Triplet(&encoded, altResult[12], altResult[33], altResult[54], 4)
	b64Triplet(&encoded, altResult[34], altResult[55], altResult[13], 4)
	b64Triplet(&encoded, altResult[56], altResult[14], altResult[35], 4)
	b64Triplet(&encoded, altResult[15], altResult[36], altResult[57], 4)
	b64Triplet(&encoded, altResult[37], altResult[58], altResult[16], 4)
	b64Triplet(&encoded, altResult[59], altResult[17], altResult[38], 4)
	b64Triplet(&encoded, altResult[18], altResult[39], altResult[60], 4)
	b64Triplet(&encoded, altResult[40], altResult[61], altResult[19], 4)
	b64Triplet(&encoded, altResult[62], altResult[20], altResult[41], 4)
	b64Triplet(&encoded, 0, 0, altResult[63], 2)

	return fmt.Sprintf("$6$rounds=%d$%s$%s", rounds, salt, encoded.String()), nil
}

func b64Triplet(out *strings.Builder, b2, b1, b0 byte, count int) {
	w := uint32(b2)<<16 | uint32(b1)<<8 | uint32(b0)
	for i := 0; i < count; i++ {
		out.WriteByte(cryptAlphabet[w&0x3f])
		w >>= 6
	}
}
