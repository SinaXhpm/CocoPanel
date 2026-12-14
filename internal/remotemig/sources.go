package remotemig

import (
	"archive/tar"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// Account is one account on the old server.
type Account struct {
	User      string `json:"user"`
	Domain    string `json:"domain"`
	Owner     string `json:"owner"`
	Plan      string `json:"plan"`
	DiskMiB   int64  `json:"disk_mib"`
	Suspended bool   `json:"suspended"`
	// Home is the home folder on the old server, when known. On AdiosPanel
	// it is always /home/<user>.
	Home string `json:"home,omitempty"`
}

// Source is an old server.
type Source interface {
	Name() string
	Version(ctx context.Context) (string, error)
	Accounts(ctx context.Context) ([]Account, error)
	// Fetch writes one account, in its panel's backup layout, to tw.
	Fetch(ctx context.Context, a Account, tw *tar.Writer) error
}

var (
	userRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	tmpNameRe = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	safeLine  = regexp.MustCompile(`^[\x20-\x7e]{0,200}$`)
	partRe    = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
)

// freeMiB reads the space available at dir on the old server.
func freeMiB(ctx context.Context, s *SSH, dir string) (int64, error) {
	out, err := s.Output(ctx, "df -Pm "+quote(dir), 4096)
	if err != nil {
		return 0, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 2 {
		return 0, errors.New("unexpected df output")
	}
	f := strings.Fields(lines[len(lines)-1])
	if len(f) < 4 {
		return 0, errors.New("unexpected df output")
	}
	return strconv.ParseInt(f[3], 10, 64)
}

// makeTemp creates a private folder on the old server and returns its path.
func makeTemp(ctx context.Context, s *SSH, base string) (string, error) {
	out, err := s.Output(ctx, "mktemp -d "+quote(base+"/.adios-migrate.XXXXXXXX"), 512)
	if err != nil {
		return "", err
	}
	dir := strings.TrimSpace(string(out))
	rest, ok := strings.CutPrefix(dir, base+"/.adios-migrate.")
	if !ok || !tmpNameRe.MatchString(rest) {
		return "", fmt.Errorf("unexpected temporary folder %q", dir)
	}
	return dir, nil
}

// removeTemp deletes the named files and the folder. It never removes a tree.
func removeTemp(s *SSH, dir string, files ...string) {
	parts := []string{}
	for _, f := range files {
		parts = append(parts, quote(dir+"/"+f))
	}
	cmd := "rmdir -- " + quote(dir)
	if len(parts) > 0 {
		cmd = "rm -f -- " + strings.Join(parts, " ") + "; " + cmd
	}
	_, _ = s.Output(context.Background(), cmd, 4096)
}

// copyEntries copies tar entries into tw, renaming each with rename (which
// returns false to drop an entry).
func copyEntries(r io.Reader, tw *tar.Writer, rename func(string) (string, bool)) (int, error) {
	tr := tar.NewReader(r)
	n := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		name, ok := rename(hdr.Name)
		if !ok {
			continue
		}
		h := *hdr
		h.Name = name
		h.Format = tar.FormatPAX
		h.Uname, h.Gname = "", ""
		if err := tw.WriteHeader(&h); err != nil {
			return n, err
		}
		if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA {
			if _, err := io.CopyN(tw, tr, h.Size); err != nil {
				return n, err
			}
		}
		n++
	}
}

// decompressStream picks gzip or zstd from the first bytes.
func decompressStream(r io.Reader) (io.Reader, func(), error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(4)
	switch {
	case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
		z, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return z, func() { z.Close() }, nil
	case len(head) == 4 && head[0] == 0x28 && head[1] == 0xb5 && head[2] == 0x2f && head[3] == 0xfd:
		z, err := zstd.NewReader(br)
		if err != nil {
			return nil, nil, err
		}
		return z, z.Close, nil
	}
	return br, func() {}, nil
}

// ---------- cPanel ----------

// CPanel reads accounts from a cPanel server.
type CPanel struct {
	SSH *SSH
	// TempBase is where pkgacct writes its small metadata archive (default /home).
	TempBase string
}

func (c *CPanel) Name() string { return "cpanel" }

func (c *CPanel) base() string {
	if c.TempBase == "" {
		return "/home"
	}
	return strings.TrimRight(c.TempBase, "/")
}

func (c *CPanel) Version(ctx context.Context) (string, error) {
	out, err := c.SSH.Output(ctx, "cat /usr/local/cpanel/version", 256)
	if err != nil {
		return "", errors.New("this is not a cPanel server (no /usr/local/cpanel/version)")
	}
	v := strings.TrimSpace(string(out))
	if !safeLine.MatchString(v) {
		return "", errors.New("unexpected cPanel version text")
	}
	return v, nil
}

// diskMiB parses WHM's "1234M" style sizes.
func diskMiB(s string) int64 {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseFloat(strings.TrimSuffix(s, "M"), 64); err == nil {
		return int64(n)
	}
	return 0
}

func (c *CPanel) Accounts(ctx context.Context) ([]Account, error) {
	out, err := c.SSH.Output(ctx, "/usr/local/cpanel/bin/whmapi1 --output=json listaccts", 64<<20)
	if err != nil {
		return nil, err
	}
	var res struct {
		Data struct {
			Acct []struct {
				User      string `json:"user"`
				Domain    string `json:"domain"`
				Owner     string `json:"owner"`
				Plan      string `json:"plan"`
				DiskUsed  string `json:"diskused"`
				Suspended int    `json:"suspended"`
				Partition string `json:"partition"`
			} `json:"acct"`
		} `json:"data"`
		Metadata struct {
			Result int    `json:"result"`
			Reason string `json:"reason"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, fmt.Errorf("listaccts: %w", err)
	}
	if res.Metadata.Result != 1 {
		return nil, fmt.Errorf("listaccts failed: %s", res.Metadata.Reason)
	}
	var accts []Account
	for _, a := range res.Data.Acct {
		if !userRe.MatchString(a.User) {
			continue
		}
		home := ""
		if partRe.MatchString(a.Partition) {
			home = "/" + a.Partition + "/" + a.User
		}
		accts = append(accts, Account{User: a.User, Domain: strings.ToLower(a.Domain), Owner: a.Owner, Plan: a.Plan, DiskMiB: diskMiB(a.DiskUsed), Suspended: a.Suspended == 1, Home: home})
	}
	return accts, nil
}

// homeDir reads the account's home from the passwd database.
func homeDir(ctx context.Context, s *SSH, user string) (string, error) {
	out, err := s.Output(ctx, "getent passwd "+quote(user), 4096)
	if err != nil {
		return "", err
	}
	f := strings.Split(strings.TrimSpace(string(out)), ":")
	if len(f) < 7 || f[0] != user {
		return "", errors.New("account not found in passwd")
	}
	home := f[5]
	if ok, _ := regexp.MatchString(`^/(home[0-9]*|usr/home)(/[A-Za-z0-9._-]+)*/`+regexp.QuoteMeta(user)+`$`, home); !ok {
		return "", fmt.Errorf("unexpected home folder %q", home)
	}
	return home, nil
}

func (c *CPanel) Fetch(ctx context.Context, a Account, tw *tar.Writer) error {
	if !userRe.MatchString(a.User) {
		return errors.New("invalid account name")
	}
	base := c.base()
	free, err := freeMiB(ctx, c.SSH, base)
	if err != nil {
		return err
	}
	// pkgacct --skiphomedir writes databases and settings only; this bound is
	// generous so a live server never runs out of space.
	if need := a.DiskMiB + 1024; free < need {
		return fmt.Errorf("the old server has %d MiB free in %s and the backup may need %d MiB; free space there or choose another folder", free, base, need)
	}
	home, err := homeDir(ctx, c.SSH, a.User)
	if err != nil {
		return err
	}
	tmp, err := makeTemp(ctx, c.SSH, base)
	if err != nil {
		return err
	}
	name := "cpmove-" + a.User + ".tar.gz"
	defer removeTemp(c.SSH, tmp, name, "cpmove-"+a.User+".tar")

	if _, err := c.SSH.Output(ctx, gentle("/usr/local/cpanel/scripts/pkgacct --skiphomedir "+quote(a.User)+" "+quote(tmp))+" >/dev/null", 1<<20); err != nil {
		return err
	}
	prefix := "cpmove-" + a.User + "/"
	err = c.SSH.Stream(ctx, "cat -- "+quote(tmp+"/"+name), func(r io.Reader) error {
		plain, done, err := decompressStream(r)
		if err != nil {
			return err
		}
		defer done()
		_, err = copyEntries(plain, tw, func(n string) (string, bool) {
			n = strings.TrimPrefix(n, "./")
			if strings.HasPrefix(n, prefix+"homedir") {
				return "", false // homes are streamed below
			}
			if !strings.HasPrefix(n, prefix) {
				n = prefix + n
			}
			return n, true
		})
		return err
	})
	if err != nil {
		return fmt.Errorf("account settings: %w", err)
	}
	// The home folder (websites and mail) is streamed, never copied on the old disk.
	return c.SSH.Stream(ctx, gentle("tar -C "+quote(home)+" --one-file-system -cf - ."), func(r io.Reader) error {
		_, err := copyEntries(r, tw, func(n string) (string, bool) {
			n = strings.TrimPrefix(strings.TrimPrefix(n, "./"), "/")
			if n == "" || n == "." {
				return "", false
			}
			return prefix + "homedir/" + n, true
		})
		return err
	})
}

// ---------- DirectAdmin ----------

// DirectAdmin reads accounts from a DirectAdmin server, using DirectAdmin's
// own backup task for each account.
type DirectAdmin struct {
	SSH *SSH
	// TempBase is where DirectAdmin writes the backup (default /home/admin).
	TempBase string
}

func (d *DirectAdmin) Name() string { return "directadmin" }

func (d *DirectAdmin) base() string {
	if d.TempBase == "" {
		return "/home/admin"
	}
	return strings.TrimRight(d.TempBase, "/")
}

func (d *DirectAdmin) Version(ctx context.Context) (string, error) {
	out, err := d.SSH.Output(ctx, "/usr/local/directadmin/directadmin v", 1024)
	if err != nil {
		return "", errors.New("this is not a DirectAdmin server (no /usr/local/directadmin/directadmin)")
	}
	v := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if !safeLine.MatchString(v) {
		return "", errors.New("unexpected DirectAdmin version text")
	}
	return v, nil
}

func (d *DirectAdmin) Accounts(ctx context.Context) ([]Account, error) {
	cmd := `for f in /usr/local/directadmin/data/users/*/user.conf; do printf '==%s\n' "$f"; cat "$f"; u="${f%user.conf}user.usage"; [ -f "$u" ] && { printf '\n--usage\n'; cat "$u"; }; done`
	out, err := d.SSH.Output(ctx, cmd, 64<<20)
	if err != nil {
		return nil, err
	}
	var accts []Account
	parse := func(text string) map[string]string {
		kv := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				if _, seen := kv[k]; !seen {
					kv[k] = v
				}
			}
		}
		return kv
	}
	for _, block := range strings.Split(string(out), "\n==") {
		conf, usage, _ := strings.Cut(strings.TrimPrefix(block, "=="), "\n--usage\n")
		kv, used := parse(conf), parse(usage)
		if !userRe.MatchString(kv["username"]) || kv["usertype"] == "admin" {
			continue
		}
		// user.usage holds the MiB in use; user.conf's quota is the limit.
		q, _ := strconv.ParseFloat(used["quota"], 64)
		accts = append(accts, Account{
			User: kv["username"], Domain: strings.ToLower(kv["domain"]), Owner: kv["creator"], Plan: kv["package"],
			DiskMiB: int64(q), Suspended: strings.EqualFold(kv["suspended"], "yes"), Home: "/home/" + kv["username"],
		})
	}
	return accts, nil
}

func (d *DirectAdmin) Fetch(ctx context.Context, a Account, tw *tar.Writer) error {
	if !userRe.MatchString(a.User) || !userRe.MatchString(a.Owner) {
		return errors.New("invalid account or owner name")
	}
	base := d.base()
	free, err := freeMiB(ctx, d.SSH, base)
	if err != nil {
		return err
	}
	// DirectAdmin's backup holds the whole account, so it needs about its size.
	if need := a.DiskMiB*11/10 + 1024; free < need {
		return fmt.Errorf("the old server has %d MiB free in %s and the backup needs about %d MiB; free space there or choose another folder", free, base, need)
	}
	tmp, err := makeTemp(ctx, d.SSH, base)
	if err != nil {
		return err
	}
	gz := "user." + a.Owner + "." + a.User + ".tar.gz"
	zs := "user." + a.Owner + "." + a.User + ".tar.zst"
	defer removeTemp(d.SSH, tmp, gz, zs)
	// DirectAdmin runs backups from its task queue; dataskq processes it now.
	task := "action=backup&append%5Fto%5Fpath=nothing&database%5Fdata%5Faware=yes&email%5Fdata%5Faware=yes" +
		"&local%5Fpath=" + strings.ReplaceAll(tmp, "/", "%2F") + "&owner=" + a.Owner + "&select%30=" + a.User +
		"&type=admin&value=multiple&when=now&where=local"
	cmd := "chmod 711 " + quote(tmp) + " && printf '%s\\n' " + quote(task) + " >> /usr/local/directadmin/data/task.queue && " +
		gentle("/usr/local/directadmin/dataskq d800") + " >/dev/null"
	if _, err := d.SSH.Output(ctx, cmd, 1<<20); err != nil {
		return err
	}
	out, err := d.SSH.Output(ctx, "ls -1 -- "+quote(tmp), 4096)
	if err != nil {
		return err
	}
	file := ""
	for _, n := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if n == gz || n == zs {
			file = n
		}
	}
	if file == "" {
		return errors.New("DirectAdmin did not write the backup; check its task log on the old server")
	}
	return d.SSH.Stream(ctx, "cat -- "+quote(tmp+"/"+file), func(r io.Reader) error {
		plain, done, err := decompressStream(r)
		if err != nil {
			return err
		}
		defer done()
		_, err = copyEntries(plain, tw, func(n string) (string, bool) {
			n = path.Clean("/" + strings.TrimPrefix(n, "./"))[1:]
			return n, n != ""
		})
		return err
	})
}
