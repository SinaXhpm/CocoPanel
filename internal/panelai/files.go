package panelai

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

// How much of a file the model sees per read_file call.
const fileShowLimit = 32 << 10

// The largest file edit_file and write_file work on: one read of the file
// service, and well within what POST /api/v1/files/write takes.
const fileEditLimit = 512 << 10

// secretFile names files that hold little but secrets. Their content never
// reaches the model: not even masked, since a line-based mask cannot know
// every format.
func secretFile(p string) bool {
	p = strings.ToLower(path.Clean("/" + p))
	base := path.Base(p)
	switch base {
	case ".htpasswd", ".pgpass", ".netrc", ".git-credentials", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"authorized_keys", "auth.json", "credentials", "credentials.json", ".my.cnf", "secrets.json", "secrets.yml",
		"secrets.yaml", "master.key":
		return true
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return strings.Contains(p, "/.ssh/") || strings.Contains(p, "/.gnupg/") || strings.HasSuffix(p, "/.docker/config.json")
}

type readPart struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	Offset     int64  `json:"offset"`
	ContentB64 string `json:"content_b64"`
	EOF        bool   `json:"eof"`
	ETag       string `json:"etag"`
}

// renderFile shows a part of a file as text, at most fileShowLimit bytes,
// cut on a character boundary, with where to go on.
func renderFile(answer []byte) (string, error) {
	var part readPart
	if err := json.Unmarshal(answer, &part); err != nil {
		return "", errors.New("the file service answered something unexpected")
	}
	if secretFile(part.Path) {
		return "", fmt.Errorf("%s holds passwords or keys, so it is not shown to the assistant; the person can open it in the file manager", part.Path)
	}
	data, err := base64.StdEncoding.DecodeString(part.ContentB64)
	if err != nil {
		return "", errors.New("the file service answered something unexpected")
	}
	if len(data) > fileShowLimit {
		data = data[:fileShowLimit]
		for len(data) > 0 && !utf8.Valid(data) {
			data = data[:len(data)-1]
		}
	}
	if !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return fmt.Sprintf("%s is a binary file of %d bytes; it cannot be shown.", part.Path, part.Size), nil
	}
	end := part.Offset + int64(len(data))
	var b strings.Builder
	fmt.Fprintf(&b, "%s, %d bytes", part.Path, part.Size)
	if part.Offset > 0 || end < part.Size {
		fmt.Fprintf(&b, "; showing bytes %d to %d", part.Offset, end)
	}
	b.WriteString(":\n")
	b.Write(data)
	if end < part.Size {
		fmt.Fprintf(&b, "\n[more: read_file with offset %d]", end)
	}
	return b.String(), nil
}

// current reads a whole file for an edit: its text and ETag. exists is
// false when there is no such file.
func current(p Panel, account, file string) (text, etag string, exists bool, err error) {
	q := url.Values{"path": {file}}
	if account != "" {
		q.Set(AccountParam, account)
	}
	status, body, err := p.Do(Call{Method: "GET", Path: "/api/v1/files/read", Query: q})
	if err != nil {
		return "", "", false, err
	}
	if status == http.StatusNotFound {
		return "", "", false, nil
	}
	if status != http.StatusOK {
		return "", "", false, errors.New(apiError(body, "the file cannot be read"))
	}
	var part readPart
	if err := json.Unmarshal(body, &part); err != nil {
		return "", "", false, errors.New("the file service answered something unexpected")
	}
	if part.Size > fileEditLimit || !part.EOF {
		return "", "", true, fmt.Errorf("%s is larger than %d KiB; edit it in the file manager", file, fileEditLimit>>10)
	}
	data, err := base64.StdEncoding.DecodeString(part.ContentB64)
	if err != nil || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return "", "", true, fmt.Errorf("%s is not a text file", file)
	}
	return string(data), part.ETag, true, nil
}

// apiError is the panel's error message in an answer.
func apiError(body []byte, fallback string) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	return fallback
}

// The mask of redacted secrets must never be written back over the
// secrets themselves.
func holdsMask(s string) bool { return strings.Contains(s, redactedMark) }

func fileCall(c *Call, file, content, etag string) {
	account := c.Body[AccountParam]
	c.Body = map[string]any{"path": file, "content_b64": base64.StdEncoding.EncodeToString([]byte(content)), "parents": true}
	if account != nil {
		c.Body[AccountParam] = account
	}
	if etag != "" {
		c.Body["if_match"] = etag
	}
}

func accountOf(c *Call) string {
	s, _ := c.Body[AccountParam].(string)
	return s
}

func prepareEdit(p Panel, in Input, c *Call) (string, error) {
	file, oldText, newText := in.Str("path"), in.Str("old_text"), in.Str("new_text")
	if secretFile(file) {
		return "", fmt.Errorf("%s holds passwords or keys; the assistant does not change it", file)
	}
	if holdsMask(oldText) || holdsMask(newText) {
		return "", errors.New("old_text or new_text holds " + redactedMark + ": masked secrets cannot be copied; pick text around them")
	}
	if oldText == "" || oldText == newText {
		return "", errors.New("old_text must be the text to replace, and new_text something else")
	}
	text, etag, exists, err := current(p, accountOf(c), file)
	if err != nil {
		return "", err
	}
	if !exists {
		return "", fmt.Errorf("there is no file %s; use write_file to make one", file)
	}
	switch n := strings.Count(text, oldText); n {
	case 0:
		return "", errors.New("old_text does not occur in the file; read it again and copy the text exactly")
	case 1:
	default:
		return "", fmt.Errorf("old_text occurs %d times; include more of the text around it so it occurs once", n)
	}
	after := strings.Replace(text, oldText, newText, 1)
	if len(after) > fileEditLimit {
		return "", fmt.Errorf("the file would be larger than %d KiB", fileEditLimit>>10)
	}
	fileCall(c, file, after, etag)
	return Diff(file, text, after), nil
}

func prepareWrite(p Panel, in Input, c *Call) (string, error) {
	file, content := in.Str("path"), in.Str("content")
	if secretFile(file) {
		return "", fmt.Errorf("%s holds passwords or keys; the assistant does not write it", file)
	}
	if holdsMask(content) {
		return "", errors.New("the content holds " + redactedMark + ": masked secrets would overwrite the real ones; use edit_file on the lines that change")
	}
	before, etag, exists, err := current(p, accountOf(c), file)
	if err != nil {
		return "", err
	}
	if exists && before == content {
		return "", errors.New("the file already has exactly this content")
	}
	fileCall(c, file, content, etag)
	if !exists {
		return Diff(file, "", content), nil
	}
	return Diff(file, before, content), nil
}
