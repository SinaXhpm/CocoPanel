package filemgr

import (
	"bufio"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// maxFound is the most matches one search returns.
	maxFound = 1_000
	// maxContent is the largest file a content search reads.
	maxContent = 20 << 20
	// maxExcerpt is how much of a matching line is shown.
	maxExcerpt = 200
)

// SearchOptions say what Search looks for. Every condition given must hold.
type SearchOptions struct {
	// Name is part of a name, or a pattern with * and ?.
	Name string
	// Content is text inside files; files that are not text, or larger than
	// 20 MiB, are passed over.
	Content       string
	CaseSensitive bool
	Type          string // file, dir or link; "" for any
	MinSize       int64
	MaxSize       int64 // 0: no limit
	// After and Before limit the modification time (Unix seconds).
	After, Before int64
	Hidden        bool // also names that start with a dot
	// Skip leaves out folders with these names, such as node_modules.
	Skip  []string
	Limit int // at most 1000; default 200
}

// Match is one thing Search found.
type Match struct {
	Path string `json:"path"`
	Entry
	// Line and Text are the first line that holds the text, Matches how
	// many lines do.
	Line    int    `json:"line,omitempty"`
	Text    string `json:"text,omitempty"`
	Matches int    `json:"matches,omitempty"`
}

// Found is the result of a search.
type Found struct {
	Matches []Match `json:"matches"`
	Scanned int64   `json:"scanned"`
	// Truncated: there may be more. Why says what stopped the search:
	// limit or time.
	Truncated bool   `json:"truncated"`
	Why       string `json:"why,omitempty"`
}

// Search looks through a folder and everything below it. When the context
// runs out of time, what was found so far is returned.
func (m *Manager) Search(ctx context.Context, p string, o SearchOptions, prog *Progress) (*Found, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	if o.Type != "" && !slices.Contains([]string{"file", "dir", "link"}, o.Type) {
		return nil, fail(CodeInvalid, "type must be file, dir or link")
	}
	if len(o.Name) > 255 || len(o.Content) > 1000 {
		return nil, fail(CodeInvalid, "the search text is too long")
	}
	if err := checkPatterns(o.Skip); err != nil {
		return nil, err
	}
	fold := func(s string) string {
		if o.CaseSensitive {
			return s
		}
		return strings.ToLower(s)
	}
	name := fold(o.Name)
	pattern := strings.ContainsAny(name, "*?")
	if pattern {
		if _, err := path.Match(name, "x"); err != nil {
			return nil, fail(CodeInvalid, "%q is not a usable name pattern", o.Name)
		}
	}
	if o.Limit <= 0 {
		o.Limit = 200
	}
	o.Limit = min(o.Limit, maxFound)
	if info, err := m.root.Stat(p); err != nil {
		return nil, explain(err, p)
	} else if !info.IsDir() {
		return nil, fail(CodeInvalid, "%s is not a folder", shown(p))
	}

	out := &Found{Matches: []Match{}}
	errFull := errors.New("full")
	err = m.walk(ctx, p, func(at string, info fs.FileInfo) error {
		if at == p {
			return nil
		}
		base := path.Base(at)
		leaveOut := (!o.Hidden && strings.HasPrefix(base, ".")) || at == trashDir || at == uploadDir ||
			strings.HasPrefix(base, tmpPrefix) || (info.IsDir() && matchesAny(o.Skip, base))
		if leaveOut {
			if info.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		out.Scanned++
		prog.add(1, 0)
		switch n := fold(base); {
		case pattern:
			if ok, _ := path.Match(name, n); !ok {
				return nil
			}
		case !strings.Contains(n, name):
			return nil
		}
		k := kind(info.Mode())
		if (o.Type != "" && k != o.Type) || (o.Content != "" && k != "file") ||
			(o.After > 0 && info.ModTime().Unix() < o.After) || (o.Before > 0 && info.ModTime().Unix() > o.Before) {
			return nil
		}
		if o.MinSize > 0 || o.MaxSize > 0 {
			if k != "file" || info.Size() < o.MinSize || (o.MaxSize > 0 && info.Size() > o.MaxSize) {
				return nil
			}
		}
		hit := Match{Path: at, Entry: m.entry(path.Dir(at), base, info)}
		if o.Content != "" {
			if !m.grep(ctx, at, info, fold(o.Content), fold, &hit) {
				return nil
			}
		}
		out.Matches = append(out.Matches, hit)
		if len(out.Matches) >= o.Limit {
			return errFull
		}
		return nil
	})
	switch {
	case errors.Is(err, errFull):
		out.Truncated, out.Why = true, "limit"
	case err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		out.Truncated, out.Why = true, "time"
	case err != nil:
		return nil, err
	}
	return out, nil
}

// grep looks for text in one file and notes the first line that has it.
func (m *Manager) grep(ctx context.Context, p string, info fs.FileInfo, want string, fold func(string) string, hit *Match) bool {
	if info.Size() > maxContent || info.Size() < int64(len(want)) {
		return false
	}
	f, err := m.openFile(p)
	if err != nil {
		return false
	}
	defer f.Close()
	if !looksLikeText(f) {
		return false
	}
	in := bufio.NewReaderSize(f, 64<<10)
	for line := 1; ; line++ {
		if line%4096 == 0 && ctx.Err() != nil {
			return hit.Matches > 0
		}
		text, err := in.ReadString('\n')
		if i := strings.Index(fold(text), want); i >= 0 {
			if hit.Matches++; hit.Matches == 1 {
				hit.Line, hit.Text = line, excerpt(text, i)
			}
		}
		if err != nil {
			return hit.Matches > 0
		}
	}
}

// excerpt cuts a long line around the match at byte i.
func excerpt(line string, i int) string {
	line = strings.TrimRight(strings.ToValidUTF8(line, "\uFFFD"), "\r\n")
	if len(line) <= maxExcerpt {
		return strings.TrimSpace(line)
	}
	// Folding can change lengths, and i may lie inside a character.
	from := min(max(i-maxExcerpt/4, 0), len(line))
	for from > 0 && from < len(line) && !utf8.RuneStart(line[from]) {
		from--
	}
	to := min(from+maxExcerpt, len(line))
	for to < len(line) && !utf8.RuneStart(line[to]) {
		to--
	}
	return strings.TrimSpace(line[from:to])
}

// FolderUse is how much space one entry of a folder takes.
type FolderUse struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Bytes int64  `json:"bytes"`
	Files int64  `json:"files"`
}

// FileUse is one large file.
type FileUse struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

// Usage is what takes the space in a folder.
type Usage struct {
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	Files   int64  `json:"files"`
	Folders int64  `json:"folders"`
	// Children are what is directly in the folder, the largest first;
	// Largest the biggest files anywhere below it.
	Children  []FolderUse `json:"children"`
	Largest   []FileUse   `json:"largest"`
	Truncated bool        `json:"truncated"`
}

// Usage adds up the space a folder takes, the way the quota counts it. A
// file with several hard links counts once. When the context runs out of
// time, the sums so far are returned.
func (m *Manager) Usage(ctx context.Context, p string, prog *Progress) (*Usage, error) {
	p, err := Clean(p)
	if err != nil {
		return nil, err
	}
	info, err := m.root.Stat(p)
	if err != nil {
		return nil, explain(err, p)
	}
	out := &Usage{Path: p, Children: []FolderUse{}, Largest: []FileUse{}}
	if !info.IsDir() {
		out.Bytes, out.Files = diskBytes(info), 1
		return out, nil
	}
	entries, err := m.readDir(p)
	if err != nil {
		return nil, explain(err, p)
	}
	seen := map[[2]uint64]bool{}
	for _, de := range entries {
		child := FolderUse{Name: strings.ToValidUTF8(de.Name(), "\uFFFD")}
		top := path.Join(p, de.Name())
		werr := m.walk(ctx, top, func(at string, info fs.FileInfo) error {
			if at == top {
				child.Type = kind(info.Mode())
			}
			if id, links := fileID(info); links > 1 && !info.IsDir() {
				if seen[id] {
					return nil
				}
				seen[id] = true
			}
			size := diskBytes(info)
			child.Bytes += size
			prog.add(1, size)
			if info.IsDir() {
				out.Folders++
				return nil
			}
			child.Files++
			if info.Mode().IsRegular() {
				out.Largest = keepLargest(out.Largest, FileUse{strings.ToValidUTF8(at, "\uFFFD"), size})
			}
			return nil
		})
		out.Bytes += child.Bytes
		out.Files += child.Files
		out.Children = append(out.Children, child)
		if werr != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				out.Truncated = true
				break
			}
			if ctx.Err() != nil {
				return nil, werr
			}
		}
	}
	slices.SortFunc(out.Children, func(a, b FolderUse) int {
		if c := cmpInt(b.Bytes, a.Bytes); c != 0 {
			return c
		}
		return NaturalCompare(a.Name, b.Name)
	})
	if len(out.Children) > 500 {
		out.Children = out.Children[:500]
	}
	return out, nil
}

// keepLargest keeps the 20 largest files, the largest first.
func keepLargest(all []FileUse, f FileUse) []FileUse {
	const keep = 20
	if len(all) == keep && f.Bytes <= all[keep-1].Bytes {
		return all
	}
	i, _ := slices.BinarySearchFunc(all, f, func(a, b FileUse) int { return cmpInt(b.Bytes, a.Bytes) })
	all = slices.Insert(all, i, f)
	return all[:min(len(all), keep)]
}

// Checksum computes a file's checksum: sha256 (the default), sha1 or md5.
func (m *Manager) Checksum(ctx context.Context, p, algorithm string, prog *Progress) (string, error) {
	var h hash.Hash
	switch algorithm {
	case "", "sha256":
		h = sha256.New()
	case "sha1":
		h = sha1.New()
	case "md5":
		h = md5.New()
	default:
		return "", fail(CodeInvalid, "the checksum can be sha256, sha1 or md5")
	}
	f, info, _, err := m.OpenContent(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	prog.expect(1, info.Size())
	if _, err := copyCtx(ctx, h, f, func(n int64) { prog.add(0, n) }); err != nil && !errors.Is(err, io.EOF) {
		return "", explain(err, p)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// searchTime is how long a search or a sum may take before what is there
// so far is returned.
const searchTime = 5 * time.Minute
