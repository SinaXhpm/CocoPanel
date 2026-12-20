package panelapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/adios-panel/adiospanel/internal/filemgr"
	"github.com/adios-panel/adiospanel/internal/panelauth"

	"golang.org/x/crypto/ssh"
)

// SSH keys (cPanel's SSH Access): who may log in over SSH and SFTP without
// the password. They are the lines of ~/.ssh/authorized_keys, which the
// account's own file service reads and writes. Lines the panel does not
// understand stay as they are.

const (
	keysFile   = ".ssh/authorized_keys"
	maxSSHKeys = 100
)

type sshKey struct {
	Name        string `json:"name"` // the key's comment
	Type        string `json:"type"` // such as ssh-ed25519
	Fingerprint string `json:"fingerprint"`
	// Options limit what the key may do, such as from="203.0.113.7".
	Options []string `json:"options,omitempty"`
	line    int
}

// readKeys returns the file's lines, the keys in them, and its version.
func (s *Server) readKeys(ctx context.Context, acct panelauth.ManagedAccount) (lines []string, keys []sshKey, etag string, err error) {
	rep, err := s.fileDo(ctx, acct, filemgr.Request{Op: "read", Path: keysFile})
	var fe *filemgr.Error
	if errors.As(err, &fe) && fe.Code == filemgr.CodeNotFound {
		return nil, []sshKey{}, "", nil
	}
	if err != nil {
		return nil, nil, "", err
	}
	var f struct {
		ContentB64 string `json:"content_b64"`
		ETag       string `json:"etag"`
		EOF        bool   `json:"eof"`
	}
	if json.Unmarshal(rep.Result, &f) != nil {
		return nil, nil, "", errors.New("the file manager's answer cannot be read")
	}
	if !f.EOF {
		return nil, nil, "", errCode(http.StatusRequestEntityTooLarge, "the file "+keysFile+" is too large to be a list of keys")
	}
	text, err := base64.StdEncoding.DecodeString(f.ContentB64)
	if err != nil {
		return nil, nil, "", err
	}
	keys = []sshKey{}
	if t := strings.TrimRight(string(text), "\r\n"); t != "" {
		lines = strings.Split(t, "\n")
	}
	for i, line := range lines {
		if k, ok := parseKey(line); ok {
			k.line = i
			keys = append(keys, k)
		}
	}
	return lines, keys, f.ETag, nil
}

func parseKey(line string) (sshKey, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || len(line) > 16<<10 {
		return sshKey{}, false
	}
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(rest) > 0 {
		return sshKey{}, false
	}
	return sshKey{Name: comment, Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Options: options}, true
}

// changeKeys changes the file, again when somebody else just did.
func (s *Server) changeKeys(ctx context.Context, acct panelauth.ManagedAccount, change func(lines []string, keys []sshKey) ([]string, error)) error {
	for attempt := 0; ; attempt++ {
		lines, keys, etag, err := s.readKeys(ctx, acct)
		if err == nil {
			lines, err = change(lines, keys)
		}
		if err != nil {
			return err
		}
		if etag == "" {
			if _, err := s.fileDo(ctx, acct, filemgr.Request{Op: "mkdir", Path: ".ssh", Mode: "0700"}); err != nil {
				return err
			}
		}
		text := ""
		if len(lines) > 0 {
			text = strings.Join(lines, "\n") + "\n"
		}
		req := filemgr.Request{Op: "write", Path: keysFile, ContentB64: base64.StdEncoding.EncodeToString([]byte(text)), Mode: "0600", IfMatch: etag}
		if etag == "" {
			req.Conflict = filemgr.ConflictFail
		}
		_, err = s.fileDo(ctx, acct, req)
		var fe *filemgr.Error
		if errors.As(err, &fe) && (fe.Code == filemgr.CodeChanged || fe.Code == filemgr.CodeExists) && attempt < 3 {
			continue
		}
		return err
	}
}

// GET /api/v1/ssh-keys?account=
func (s *Server) handleListSSHKeys(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	acct, d, ok := s.ownAccount(w, r, sess, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	_, keys, _, err := s.readKeys(r.Context(), acct)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	access := "the account may not log in over SSH or SFTP; the setting access.shell changes that"
	switch d.Shell {
	case "sftp":
		access = "files only (SFTP)"
	case "jailed":
		access = "files (SFTP) and a terminal (SSH)"
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "keys": keys, "max": maxSSHKeys, "keys_only": d.SSHKeysOnly,
		"connect": map[string]any{"server": s.publicHost(r), "port": 22, "user": acct.Account, "access": access}})
}

// POST /api/v1/ssh-keys {account, op, key, name, fingerprint}. op is add
// (a public key), generate (a new pair; the private key is shown once) or
// delete.
func (s *Server) handleSSHKeyAction(w http.ResponseWriter, r *http.Request, sess panelauth.Session, _ string) {
	var body struct {
		Account     string `json:"account"`
		Op          string `json:"op"`
		Key         string `json:"key"`
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeJSON(r, 64<<10, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	acct, ok := s.managedAccountFor(w, r, sess, body.Account)
	if !ok {
		return
	}
	name := strings.Join(strings.Fields(body.Name), " ")
	if len(name) > 100 || strings.ContainsFunc(name, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		writeErr(w, http.StatusBadRequest, "a key's name has at most 100 characters")
		return
	}
	out := map[string]any{"ok": true}
	target := body.Fingerprint
	var err error
	switch body.Op {
	case "add", "generate":
		line := ""
		if body.Op == "add" {
			line, err = usableKey(body.Key, name)
		} else {
			if name == "" {
				name = acct.Account
			}
			line, err = generateKey(name, out)
		}
		if err == nil {
			key, _ := parseKey(line)
			target, out["key"] = key.Fingerprint, key
			err = s.changeKeys(r.Context(), acct, func(lines []string, keys []sshKey) ([]string, error) {
				if slices.ContainsFunc(keys, func(k sshKey) bool { return k.Fingerprint == key.Fingerprint }) {
					return nil, errCode(http.StatusConflict, "this key is already in the list")
				}
				if len(keys) >= maxSSHKeys {
					return nil, errCode(http.StatusConflict, "the list is full; delete a key first")
				}
				return append(lines, line), nil
			})
		}
	case "delete":
		err = s.changeKeys(r.Context(), acct, func(lines []string, keys []sshKey) ([]string, error) {
			i := slices.IndexFunc(keys, func(k sshKey) bool { return k.Fingerprint == body.Fingerprint })
			if i < 0 {
				return nil, errCode(http.StatusNotFound, "there is no key with this fingerprint")
			}
			return slices.Delete(lines, keys[i].line, keys[i].line+1), nil
		})
	default:
		writeErr(w, http.StatusBadRequest, "op must be add, generate or delete")
		return
	}
	s.auditResult(r, sess, "ssh-key-"+body.Op, acct.Account+": "+target, err)
	if err != nil {
		writeFileErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// usableKey checks a public key somebody pasted and returns its line.
func usableKey(text, name string) (string, error) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "PRIVATE KEY") {
		return "", errCode(http.StatusBadRequest, "this is a private key, which must stay with you; add the public one, the file that ends in .pub")
	}
	// One line; programs that show long lines broken in two do not help.
	pub, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(strings.ReplaceAll(strings.ReplaceAll(text, "\r", ""), "\n", " ")))
	if err != nil || len(rest) > 0 {
		return "", errCode(http.StatusBadRequest, "this is not a public SSH key; one starts with ssh-ed25519 or ssh-rsa")
	}
	if ck, ok := pub.(ssh.CryptoPublicKey); ok {
		if k, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok && k.N.BitLen() < 2048 {
			return "", errCode(http.StatusBadRequest, "this RSA key is too short to be safe; make a new one")
		}
	}
	if pub.Type() == "ssh-dss" {
		return "", errCode(http.StatusBadRequest, "SSH servers no longer accept DSA keys; make an ed25519 one")
	}
	if name == "" {
		name = strings.Join(strings.Fields(comment), " ")
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if len(options) > 0 {
		line = strings.Join(options, ",") + " " + line
	}
	if name != "" {
		line += " " + name
	}
	if k, ok := parseKey(line); !ok || k.Fingerprint != ssh.FingerprintSHA256(pub) {
		return "", errCode(http.StatusBadRequest, "this key cannot be used")
	}
	return line, nil
}

// generateKey makes a pair and puts the private key into out. The panel
// keeps no copy.
func generateKey(name string, out map[string]any) (string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, name)
	if err != nil {
		return "", err
	}
	out["private_key"] = string(pem.EncodeToMemory(block))
	out["note"] = "Save the private key as a file now; it is shown only once. Programs such as WinSCP, FileZilla and ssh -i use it instead of a password."
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + name, nil
}
