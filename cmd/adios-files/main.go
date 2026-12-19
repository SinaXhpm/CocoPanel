// adios-files is the file manager's hands. The root agent runs it as the
// account's own user, so it can only touch what the customer could over
// SFTP; every path is also opened through os.Root at the account's home,
// so neither ".." nor a symbolic link can lead outside it.
//
//	adios-files list     --home DIR --path P
//	adios-files read     --home DIR --path P [--offset N]          (512 KiB a call)
//	adios-files write    --home DIR --path P [--append] [--b64] [--mode M] < data (256 KiB a call)
//	adios-files upload   --home DIR --path P [--mode M] < data        (a whole file, up to 1 GiB)
//	adios-files mkdir    --home DIR --path P
//	adios-files rename   --home DIR --path P --to Q
//	adios-files delete   --home DIR --path P
//	adios-files chmod    --home DIR --path P --mode M
//	adios-files extract  --home DIR --path ARCHIVE --to DIR        (zip, tar, tar.gz)
//	adios-files compress --home DIR --path P --to ARCHIVE.zip
//	adios-files usage    --home DIR --path P                       (bytes in files under P)
//
// --root R (any operation) works inside the folder R of the home instead,
// made first when missing: an FTP account's own login sees only its folder.
// Each prints one JSON object; errors go to stderr with exit status 1.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	readChunk   = 512 << 10
	writeChunk  = 256 << 10
	maxUpload   = 1 << 30
	maxEntries  = 200_000
	maxListed   = 5_000
	maxUnpacked = 8 << 30 // bytes an archive may unpack to
)

// rel turns a path given by the panel into one under the home: leading
// slashes and "." are dropped, ".." may not climb out.
func rel(p string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(p, "\\", "/"))
	if strings.ContainsRune(clean, 0) {
		return "", errors.New("invalid path")
	}
	r := strings.TrimPrefix(clean, "/")
	if r == "" {
		return ".", nil
	}
	return r, nil
}

type entry struct {
	Name   string `json:"name"`
	Type   string `json:"type"` // file, dir, link, other
	Size   int64  `json:"size"`
	Mode   string `json:"mode"`
	MTime  int64  `json:"mtime"`
	Target string `json:"target,omitempty"`
}

func kind(m fs.FileMode) string {
	switch {
	case m.IsDir():
		return "dir"
	case m&fs.ModeSymlink != 0:
		return "link"
	case m.IsRegular():
		return "file"
	}
	return "other"
}

func list(root *os.Root, p string) (any, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	des, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	out := []entry{}
	for _, de := range des {
		if len(out) == maxListed {
			break
		}
		info, err := de.Info()
		if err != nil {
			continue
		}
		e := entry{Name: de.Name(), Type: kind(info.Mode()), Size: info.Size(),
			Mode: fmt.Sprintf("%04o", info.Mode().Perm()), MTime: info.ModTime().Unix()}
		if e.Type == "link" {
			e.Target, _ = root.Readlink(path.Join(p, de.Name()))
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Type == "dir") != (out[j].Type == "dir") {
			return out[i].Type == "dir"
		}
		return out[i].Name < out[j].Name
	})
	return map[string]any{"path": p, "entries": out, "truncated": len(des) > maxListed}, nil
}

func read(root *os.Root, p string, offset int64) (any, error) {
	f, err := root.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a file")
	}
	if offset < 0 || offset > info.Size() {
		return nil, errors.New("offset past the end of the file")
	}
	buf := make([]byte, min(int64(readChunk), info.Size()-offset))
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return map[string]any{"path": p, "size": info.Size(), "offset": offset,
		"content_b64": base64.StdEncoding.EncodeToString(buf[:n]), "eof": offset+int64(n) >= info.Size()}, nil
}

func parseMode(s string, def fs.FileMode) (fs.FileMode, error) {
	if s == "" {
		return def, nil
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0, errors.New("mode must be octal permissions such as 0644")
	}
	return fs.FileMode(v), nil
}

func write(root *os.Root, p string, appendMode, b64 bool, mode fs.FileMode, in io.Reader) (any, error) {
	if b64 {
		in = base64.NewDecoder(base64.StdEncoding, in)
	}
	data, err := io.ReadAll(io.LimitReader(in, writeChunk+1))
	if err != nil {
		return nil, err
	}
	if len(data) > writeChunk {
		return nil, errors.New("send at most 256 KiB at a time (use append)")
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if appendMode {
		flags = os.O_WRONLY | os.O_CREATE | os.O_APPEND
	}
	f, err := root.OpenFile(p, flags, mode)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	info, err := root.Stat(p)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": p, "size": info.Size()}, nil
}

// upload writes a whole file from stdin: into a hidden file next to the
// target first, then renamed over it, so the target is never half written.
func upload(root *os.Root, p string, mode fs.FileMode, in io.Reader) (any, error) {
	if p == "." {
		return nil, errors.New("choose a file name")
	}
	tmp := path.Join(path.Dir(p), fmt.Sprintf(".adios-upload-%d", os.Getpid()))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(in, maxUpload+1))
	if err == nil && n > maxUpload {
		err = errors.New("files over 1 GiB go over SFTP")
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, p)
	}
	if err != nil {
		_ = root.Remove(tmp)
		return nil, err
	}
	return map[string]any{"path": p, "size": n}, nil
}

// count walks a tree, stopping past maxEntries.
func count(root *os.Root, p string) (int, error) {
	n := 0
	err := fs.WalkDir(root.FS(), p, func(_ string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n++
		if n > maxEntries {
			return errors.New("too many files to do at once; use SSH or SFTP")
		}
		return nil
	})
	return n, err
}

func remove(root *os.Root, p string) (any, error) {
	if p == "." {
		return nil, errors.New("the home folder itself cannot be deleted")
	}
	info, err := root.Lstat(p)
	if err != nil {
		return nil, err
	}
	n := 1
	if info.IsDir() {
		if n, err = count(root, p); err != nil {
			return nil, err
		}
	}
	if err := root.RemoveAll(p); err != nil {
		return nil, err
	}
	return map[string]any{"path": p, "removed": n}, nil
}

// extract unpacks a zip or tar archive under dir: only files and folders,
// names that stay inside dir, at most maxEntries and maxUnpacked bytes.
func extract(root *os.Root, archive, dir string) (any, error) {
	if err := root.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	files, skipped := 0, 0
	var total int64
	place := func(name string, isDir bool, mode fs.FileMode, size int64, body io.Reader) error {
		// rel cleans the name against a virtual root, so "../x" lands at
		// dir/x; os.Root keeps everything inside the home besides.
		r, err := rel(name)
		if err != nil {
			return err
		}
		if r == "." {
			return nil
		}
		target := path.Join(dir, r)
		if isDir {
			return root.MkdirAll(target, 0o755)
		}
		if files++; files > maxEntries {
			return errors.New("the archive holds too many files")
		}
		if total += size; total > maxUnpacked {
			return errors.New("the archive unpacks to more than 8 GiB")
		}
		if err := root.MkdirAll(path.Dir(target), 0o755); err != nil {
			return err
		}
		f, err := root.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode&0o755|0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, io.LimitReader(body, maxUnpacked))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
	af, err := root.Open(archive)
	if err != nil {
		return nil, err
	}
	defer af.Close()
	info, err := af.Stat()
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(archive)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		zr, err := zip.NewReader(af, info.Size())
		if err != nil {
			return nil, err
		}
		for _, zf := range zr.File {
			m := zf.Mode()
			if m&fs.ModeSymlink != 0 || !(m.IsDir() || m.IsRegular()) {
				skipped++
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				return nil, err
			}
			err = place(zf.Name, m.IsDir(), m.Perm(), int64(zf.UncompressedSize64), rc)
			rc.Close()
			if err != nil {
				return nil, err
			}
		}
	case strings.HasSuffix(lower, ".tar"), strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		var r io.Reader = af
		if !strings.HasSuffix(lower, ".tar") {
			gz, err := gzip.NewReader(af)
			if err != nil {
				return nil, err
			}
			defer gz.Close()
			r = gz
		}
		tr := tar.NewReader(r)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			switch h.Typeflag {
			case tar.TypeDir:
				err = place(h.Name, true, 0, 0, nil)
			case tar.TypeReg:
				err = place(h.Name, false, fs.FileMode(h.Mode).Perm(), h.Size, tr)
			default:
				skipped++ // links, devices and the like are never created
			}
			if err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("only .zip, .tar, .tar.gz and .tgz archives")
	}
	return map[string]any{"to": dir, "files": files, "skipped": skipped, "bytes": total}, nil
}

// compress zips a file or folder (links are left out).
func compress(root *os.Root, src, dst string) (any, error) {
	if !strings.HasSuffix(strings.ToLower(dst), ".zip") {
		return nil, errors.New("the archive name must end in .zip")
	}
	if _, err := count(root, src); err != nil {
		return nil, err
	}
	out, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	zw := zip.NewWriter(out)
	files := 0
	base := path.Dir(src)
	err = fs.WalkDir(root.FS(), src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dst || !(d.IsDir() || d.Type().IsRegular()) {
			return nil
		}
		name := strings.TrimPrefix(strings.TrimPrefix(p, base), "/")
		if d.IsDir() {
			if name != "" {
				_, err = zw.Create(name + "/")
			}
			return err
		}
		f, err := root.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		files++
		_, err = io.Copy(w, f)
		return err
	})
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = root.Remove(dst)
		return nil, err
	}
	return map[string]any{"archive": dst, "files": files}, nil
}

// usage adds up the sizes of the plain files under p (a mailbox's mail, for
// example), looking at no more than maxEntries entries. Nothing there yet
// counts as empty.
func usage(root *os.Root, p string) (any, error) {
	if _, err := root.Lstat(p); errors.Is(err, fs.ErrNotExist) {
		return map[string]any{"path": p, "bytes": 0, "files": 0, "truncated": false}, nil
	} else if err != nil {
		return nil, err
	}
	var total int64
	seen, files, truncated := 0, 0, false
	_ = fs.WalkDir(root.FS(), p, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // gone meanwhile, or unreadable: left out
		}
		if seen++; seen > maxEntries {
			truncated = true
			return fs.SkipAll
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			files++
			total += info.Size()
		}
		return nil
	})
	return map[string]any{"path": p, "bytes": total, "files": files, "truncated": truncated}, nil
}

// subRoot opens the folder dir of the home as the root everything stays in,
// making it first when it is missing.
func subRoot(home *os.Root, dir string) (*os.Root, error) {
	r, err := rel(dir)
	if err != nil {
		return nil, err
	}
	if r == "." {
		return nil, errors.New("--root must name a folder in the home")
	}
	if err := home.MkdirAll(r, 0o755); err != nil {
		return nil, err
	}
	return home.OpenRoot(r)
}

func run(args []string, in io.Reader) (any, error) {
	if len(args) == 0 {
		return nil, errors.New("expected an operation")
	}
	op := args[0]
	fl := flag.NewFlagSet(op, flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	home := fl.String("home", "", "the account's home")
	sub := fl.String("root", "", "a folder of the home to work inside")
	p := fl.String("path", "", "path under the home")
	to := fl.String("to", "", "second path under the home")
	modeStr := fl.String("mode", "", "octal permissions")
	offset := fl.Int64("offset", 0, "read from this byte")
	appendMode := fl.Bool("append", false, "append instead of replacing")
	b64 := fl.Bool("b64", false, "the data on stdin is base64")
	if err := fl.Parse(args[1:]); err != nil {
		return nil, err
	}
	if *home == "" || !filepath.IsAbs(*home) {
		return nil, errors.New("--home must be absolute")
	}
	root, err := os.OpenRoot(*home)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if *sub != "" {
		if root, err = subRoot(root, *sub); err != nil {
			return nil, err
		}
		defer root.Close()
	}
	src, err := rel(*p)
	if err != nil {
		return nil, err
	}
	switch op {
	case "list":
		return list(root, src)
	case "usage":
		return usage(root, src)
	case "read":
		return read(root, src, *offset)
	case "write":
		mode, err := parseMode(*modeStr, 0o644)
		if err != nil {
			return nil, err
		}
		return write(root, src, *appendMode, *b64, mode, in)
	case "upload":
		mode, err := parseMode(*modeStr, 0o644)
		if err != nil {
			return nil, err
		}
		return upload(root, src, mode, in)
	case "mkdir":
		return map[string]any{"path": src}, root.MkdirAll(src, 0o755)
	case "delete":
		return remove(root, src)
	case "chmod":
		mode, err := parseMode(*modeStr, 0)
		if err != nil || *modeStr == "" {
			return nil, errors.New("mode must be octal permissions such as 0644")
		}
		return map[string]any{"path": src, "mode": fmt.Sprintf("%04o", mode)}, root.Chmod(src, mode)
	}
	dst, err := rel(*to)
	if err != nil {
		return nil, err
	}
	switch op {
	case "rename":
		if src == "." || dst == "." {
			return nil, errors.New("the home folder itself cannot be moved")
		}
		return map[string]any{"path": src, "to": dst}, root.Rename(src, dst)
	case "extract":
		return extract(root, src, dst)
	case "compress":
		return compress(root, src, dst)
	}
	return nil, errors.New("unknown operation")
}

func main() {
	out, err := run(os.Args[1:], os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
}
