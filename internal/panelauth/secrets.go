package panelauth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Secrets such as TOTP seeds are sealed with AES-256-GCM before they reach
// SQLite, so a copied database file or a `VACUUM INTO` backup does not reveal
// them.
//
// By default the key lives in `<state>/secrets.key` (mode 0600), shared by the
// service and every panel command. An operator who wants the key outside the
// state directory can pass it as a systemd credential
// (`LoadCredential=panel-secrets.key:/etc/adios/panel-secrets.key`) to every
// panel process. A sealed check value in the database makes a process with
// the wrong key refuse to start rather than seal anything.

const (
	sealedPrefix      = "enc1:"
	secretKeyFile     = "secrets.key"
	secretsCredential = "panel-secrets.key"
)

type secretBox struct {
	aead cipher.AEAD
}

func decodeKey(raw []byte) ([]byte, error) {
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("secrets key must be 64 hexadecimal characters")
	}
	return key, nil
}

func loadSecretKey(stateDir string) ([]byte, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		raw, err := os.ReadFile(filepath.Join(dir, secretsCredential))
		if err == nil {
			return decodeKey(raw)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	path := filepath.Join(stateDir, secretKeyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		return decodeKey(raw)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return key, f.Close()
}

func newSecretBox(key []byte) (*secretBox, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &secretBox{aead: aead}, nil
}

// seal encrypts plain, binding it to aad (the row it belongs to).
func (b *secretBox) seal(plain, aad string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nonce, nonce, []byte(plain), []byte(aad))
	return sealedPrefix + base64.RawStdEncoding.EncodeToString(out), nil
}

// open decrypts a sealed value. Values from older releases, stored before
// sealing existed, are returned unchanged; Open migrates them at startup.
func (b *secretBox) open(stored, aad string) (string, error) {
	if !strings.HasPrefix(stored, sealedPrefix) {
		return stored, nil
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(stored, sealedPrefix))
	ns := b.aead.NonceSize()
	if err != nil || len(raw) < ns+b.aead.Overhead() {
		return "", errors.New("sealed secret is malformed")
	}
	plain, err := b.aead.Open(nil, raw[:ns], raw[ns:], []byte(aad))
	if err != nil {
		return "", errors.New("sealed secret cannot be opened with this key")
	}
	return string(plain), nil
}

func totpAAD(username string) string {
	return "totp:" + username
}
