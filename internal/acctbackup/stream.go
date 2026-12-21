package acctbackup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/bzip2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// Limits bound what one archive may do. Zero fields take the defaults.
type Limits struct {
	MaxEntries    int   // entries across the archive and nested archives
	MaxTotalBytes int64 // file bytes written
	MaxFileBytes  int64 // one file
	MaxMetaBytes  int64 // one metadata file kept in memory
	MaxMetaTotal  int64 // all metadata kept in memory
}

func (l Limits) withDefaults() Limits {
	if l.MaxEntries <= 0 {
		l.MaxEntries = 5_000_000
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = 2 << 40
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = 256 << 30
	}
	if l.MaxMetaBytes <= 0 {
		l.MaxMetaBytes = 8 << 20
	}
	if l.MaxMetaTotal <= 0 {
		l.MaxMetaTotal = 128 << 20
	}
	return l
}

// maxNesting is how deep archives inside archives may go (Hestia and
// DirectAdmin store tarballs inside the backup tarball).
const maxNesting = 2

var (
	magicGzip  = []byte{0x1f, 0x8b}
	magicZstd  = []byte{0x28, 0xb5, 0x2f, 0xfd}
	magicBzip2 = []byte("BZh")
	magicXz    = []byte{0xfd, '7', 'z', 'X', 'Z', 0}
	magicZip   = []byte("PK\x03\x04")
)

// openPGP reports data that starts like an OpenPGP encrypted message, as
// gpg writes it (RFC 9580: a public-key or symmetric-key encrypted session
// key packet first), and is not a tar archive.
func openPGP(head []byte) bool {
	if len(head) >= 262 && string(head[257:262]) == "ustar" {
		return false
	}
	if bytes.HasPrefix(head, []byte("-----BEGIN PGP MESSAGE-----")) {
		return true
	}
	if len(head) == 0 {
		return false
	}
	var tag byte
	switch b := head[0]; {
	case b&0xc0 == 0xc0:
		tag = b & 0x3f
	case b&0x80 != 0:
		tag = b >> 2 & 0x0f
	default:
		return false
	}
	return tag == 1 || tag == 3
}

// decompress detects gzip, zstd, bzip2 or plain data. The returned closer
// releases decoder resources.
func decompress(r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(512)
	switch {
	case bytes.HasPrefix(head, magicZip):
		return nil, nil, errors.New("ZIP archives are not supported; unpack it and pack the files into a tar")
	case openPGP(head):
		return nil, nil, errors.New("the archive is encrypted with OpenPGP (gpg); decrypt it first")
	case bytes.HasPrefix(head, magicGzip):
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("gzip: %w", err)
		}
		z.Multistream(true)
		return z, func() { z.Close() }, nil
	case bytes.HasPrefix(head, magicZstd):
		z, err := zstd.NewReader(br, zstd.WithDecoderMaxWindow(1<<30), zstd.WithDecoderConcurrency(0))
		if err != nil {
			return nil, nil, fmt.Errorf("zstd: %w", err)
		}
		return z, z.Close, nil
	case bytes.HasPrefix(head, magicBzip2):
		return bzip2.NewReader(br), func() {}, nil
	case bytes.HasPrefix(head, magicXz):
		return nil, nil, errors.New("xz-compressed archives are not supported; recompress with gzip or zstd")
	}
	return br, func() {}, nil
}

// cleanArchivePath validates an archive member name and returns it cleaned,
// without leading "./".
func cleanArchivePath(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, "\\\x00") || strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("unsafe archive path %q", raw)
	}
	var parts []string
	for _, seg := range strings.Split(strings.TrimSuffix(raw, "/"), "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", fmt.Errorf("archive path escapes with '..': %q", raw)
		}
		if len(seg) > 255 {
			return "", fmt.Errorf("archive path segment too long: %q", raw)
		}
		parts = append(parts, seg)
	}
	return strings.Join(parts, "/"), nil
}

// linkStaysInside reports whether a relative symlink target placed at rel
// resolves inside the same tree.
func linkStaysInside(rel, target string) bool {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsAny(target, "\\\x00") || len(target) > 4096 {
		return false
	}
	depth := strings.Count(rel, "/")
	for _, seg := range strings.Split(target, "/") {
		switch seg {
		case "", ".":
		case "..":
			depth--
			if depth < 0 {
				return false
			}
		default:
			depth++
		}
	}
	return true
}

// counter tracks limits across nested archives.
type counter struct {
	lim       Limits
	entries   int
	bytes     int64
	metaBytes int64
	expanded  int64 // bytes decompressed from members of the archive
	nested    int   // compressed members opened
}

func (c *counter) entry() error {
	c.entries++
	if c.entries > c.lim.MaxEntries {
		return fmt.Errorf("archive has more than %d entries", c.lim.MaxEntries)
	}
	return nil
}

// maxNestedArchives bounds how many archives and compressed dumps inside a
// backup are opened (Plesk keeps one per mailbox and database).
const maxNestedArchives = 100_000

// expand opens a compressed member (a nested archive or dump). What it
// decompresses counts against MaxTotalBytes even when nothing is written,
// so a small member cannot expand without bound during an inspection.
func (c *counter) expand(r io.Reader) (io.Reader, func(), error) {
	c.nested++
	if c.nested > maxNestedArchives {
		return nil, nil, fmt.Errorf("backup holds more than %d archives", maxNestedArchives)
	}
	plain, done, err := decompress(r)
	if err != nil {
		return nil, nil, err
	}
	return &expandReader{r: plain, c: c}, done, nil
}

type expandReader struct {
	r io.Reader
	c *counter
}

func (e *expandReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.c.expanded += int64(n)
	if e.c.expanded > e.c.lim.MaxTotalBytes {
		return n, errors.New("archives inside the backup expand beyond the total size limit")
	}
	return n, err
}

// Sink writes archive data into an account home and a dump directory. Both
// are opened with os.Root, so nothing can be written outside them, even
// through symlinks already present in the home.
type Sink struct {
	home  *os.Root
	dumps *os.Root
	// chown is nil where files can only become the account's (see owner.go).
	chown func(root *os.Root, rel string, uid, gid int) error
}

// NewSink opens the destination directories. Either may be empty to drop
// that kind of data.
func NewSink(homeDir, dumpDir string) (*Sink, error) {
	s := &Sink{}
	if inNamespace() {
		s.chown = (*os.Root).Lchown
	}
	var err error
	if homeDir != "" {
		if s.home, err = os.OpenRoot(homeDir); err != nil {
			return nil, err
		}
	}
	if dumpDir != "" {
		if s.dumps, err = os.OpenRoot(dumpDir); err != nil {
			if s.home != nil {
				s.home.Close()
			}
			return nil, err
		}
	}
	return s, nil
}

func (s *Sink) Close() {
	if s == nil {
		return
	}
	if s.home != nil {
		s.home.Close()
	}
	if s.dumps != nil {
		s.dumps.Close()
	}
}

func (s *Sink) root(dumps bool) *os.Root {
	if s == nil {
		return nil
	}
	if dumps {
		return s.dumps
	}
	return s.home
}

func parentDir(root *os.Root, rel string) error {
	if dir := path.Dir(rel); dir != "." {
		return root.MkdirAll(dir, 0o755)
	}
	return nil
}

// clearOld removes what is at rel, unless it is a folder, so a restored file
// takes its place instead of being written into it. Writing into a link would
// change another file, and Linux refuses to write into a running program.
func clearOld(root *os.Root, rel string) {
	if fi, err := root.Lstat(rel); err == nil && !fi.IsDir() {
		_ = root.Remove(rel)
	}
}

// moveTree moves src onto dst inside root, as unpacking src's entries at dst
// would have done (writeEntry): folders merge and keep their mode, anything
// else at dst gives way to what src has, and a folder at dst stays where src
// has a file or link. It returns how many of src's entries stayed behind for
// that reason. Links are never followed; a missing src moves nothing.
func moveTree(root *os.Root, src, dst string) (kept int, err error) {
	sfi, err := root.Lstat(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	dfi, err := root.Lstat(dst)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := parentDir(root, dst); err != nil {
			return 0, err
		}
		return 0, root.Rename(src, dst)
	case err != nil:
		return 0, err
	case dfi.IsDir() && sfi.IsDir():
		names, err := entryNames(root, src)
		if err != nil {
			return 0, err
		}
		for _, n := range names {
			k, err := moveTree(root, src+"/"+n, path.Join(dst, n))
			kept += k
			if err != nil {
				return kept, err
			}
		}
		return kept, nil
	case dfi.IsDir():
		return 1, nil
	}
	if err := root.Remove(dst); err != nil {
		return 0, err
	}
	return 0, root.Rename(src, dst)
}

// entryNames lists every entry of a folder inside root.
func entryNames(root *os.Root, dir string) ([]string, error) {
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.Readdirnames(-1)
}

// writeEntry stores one tar entry at rel. Regular files, directories and
// symlinks that stay inside the tree are kept; everything else is skipped.
func (s *Sink) writeEntry(dumps bool, rel string, hdr *tar.Header, r io.Reader, c *counter) (bool, error) {
	root := s.root(dumps)
	if root == nil || rel == "" {
		return false, nil
	}
	mode := fs.FileMode(hdr.Mode) & 0o777 // no setuid, setgid or sticky bits
	switch hdr.Typeflag {
	case tar.TypeDir:
		if err := root.MkdirAll(rel, 0o755); err != nil {
			return false, err
		}
		_ = root.Chmod(rel, mode|0o700)
		s.giveBack(root, rel, hdr)
		return true, nil
	case tar.TypeSymlink:
		if !linkStaysInside(rel, hdr.Linkname) {
			return false, nil
		}
		if err := parentDir(root, rel); err != nil {
			return false, err
		}
		if fi, err := root.Lstat(rel); err == nil {
			if fi.IsDir() {
				return false, nil
			}
			_ = root.Remove(rel)
		}
		if err := root.Symlink(hdr.Linkname, rel); err != nil {
			return true, err
		}
		s.giveBack(root, rel, hdr)
		return true, nil
	case tar.TypeReg, tar.TypeRegA:
	default:
		return false, nil // hard links, devices, FIFOs
	}
	if hdr.Size > c.lim.MaxFileBytes {
		return false, fmt.Errorf("%s is larger than the %d byte limit", rel, c.lim.MaxFileBytes)
	}
	if c.bytes+hdr.Size > c.lim.MaxTotalBytes {
		return false, errors.New("archive data exceeds the total size limit")
	}
	if err := parentDir(root, rel); err != nil {
		return false, err
	}
	clearOld(root, rel)
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode|0o600)
	if err != nil {
		return false, err
	}
	n, err := io.Copy(f, io.LimitReader(r, hdr.Size))
	c.bytes += n
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	_ = root.Chmod(rel, mode|0o600)
	if !hdr.ModTime.IsZero() {
		_ = root.Chtimes(rel, time.Time{}, hdr.ModTime)
	}
	s.giveBack(root, rel, hdr)
	return true, nil
}

// writeStream stores a plain byte stream (a decompressed dump) at rel.
func (s *Sink) writeStream(dumps bool, rel string, r io.Reader, c *counter) (int64, error) {
	root := s.root(dumps)
	if root == nil {
		return io.Copy(io.Discard, r)
	}
	if err := parentDir(root, rel); err != nil {
		return 0, err
	}
	clearOld(root, rel)
	f, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	limit := c.lim.MaxTotalBytes - c.bytes
	n, err := io.Copy(f, io.LimitReader(r, limit+1))
	c.bytes += n
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = errors.New("archive data exceeds the total size limit")
	}
	return n, err
}

// readMeta keeps a small file in memory.
func readMeta(r io.Reader, c *counter) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, c.lim.MaxMetaBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > c.lim.MaxMetaBytes {
		return "", errors.New("metadata file exceeds its size limit")
	}
	c.metaBytes += int64(len(b))
	if c.metaBytes > c.lim.MaxMetaTotal {
		return "", errors.New("archive metadata exceeds its size limit")
	}
	return string(b), nil
}
