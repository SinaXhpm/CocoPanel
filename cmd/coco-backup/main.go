// coco-backup reads and writes whole-account backups: CocoPanel's own
// format, cPanel, DirectAdmin, HestiaCP and CyberPanel (read and write),
// VestaCP, Plesk, aaPanel and CWP (read).
//
// The root agent runs it as the account's own user, inside the account's
// slice, so it can only touch what the customer could:
//
//	coco-backup inspect [--format F] [--account NAME] [--input-in-home FILE --home DIR] < archive
//	coco-backup unpack  --home DIR --dumps DIR [--format F] [--account NAME] [--input-in-home FILE] < archive
//	coco-backup pack    --format F --bundle FILE [--home DIR] [--dumps DIR] [--temp DIR] > archive
//	coco-backup convert --to F [--from F] [--account NAME] [--temp DIR] < archive > archive
//
// inspect and unpack print one JSON report on stdout. inspect's report has
// the check: the holds that stop a restore into --account. --temp names the
// folder for temporary files, instead of $TMPDIR: the archives inside a
// DirectAdmin or Hestia backup are written there first, and convert
// unpacks the whole account there.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/coco-panel/cocopanel/internal/acctbackup"
	"github.com/coco-panel/cocopanel/internal/migration"
)

// Report is the JSON printed by inspect and unpack.
type Report struct {
	Product       acctbackup.Product      `json:"product"`
	Bundle        acctbackup.Bundle       `json:"bundle"`
	Dumps         []acctbackup.Dump       `json:"dumps"`
	Entries       int                     `json:"entries"`
	Files         int                     `json:"files"`
	Bytes         int64                   `json:"bytes"`
	Skipped       int                     `json:"skipped"`
	Mail          acctbackup.MailSummary  `json:"mail"`
	MailFix       *acctbackup.MailFix     `json:"mail_fix,omitempty"`
	PlannerInputs migration.ArchiveInputs `json:"planner_inputs"`
	// Check (inspect only): what would stop a restore into --account, or
	// into the backup's own account without it.
	Check *acctbackup.Check `json:"check,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "coco-backup:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: coco-backup inspect|unpack|pack|convert [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	format := fs.String("format", "", "backup format: coco, cpanel, directadmin, hestia, cyberpanel, plesk, aapanel, cwp (default: detect)")
	home := fs.String("home", "", "account home directory")
	dumps := fs.String("dumps", "", "directory for database dumps")
	account := fs.String("account", "", "account name to restore as")
	input := fs.String("input-in-home", "", "read the archive from this file inside --home instead of stdin")
	bundlePath := fs.String("bundle", "", "account description (JSON) for pack")
	to := fs.String("to", "", "target format for convert")
	compress := fs.String("compress", "", "pack: \"none\" writes a plain tar (for restic); default compresses")
	from := fs.String("from", "", "source format for convert (default: detect)")
	temp := fs.String("temp", "", "pack and convert: folder for temporary files (default: $TMPDIR)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}

	switch args[0] {
	case "inspect", "unpack":
		prod, err := acctbackup.ParseProduct(*format)
		if err != nil {
			return err
		}
		in, closeIn, err := openInput(stdin, *home, *input)
		if err != nil {
			return err
		}
		defer closeIn()
		var sink *acctbackup.Sink
		if args[0] == "unpack" {
			if *home == "" || *dumps == "" {
				return errors.New("unpack needs --home and --dumps")
			}
			if sink, err = acctbackup.NewSink(*home, *dumps); err != nil {
				return err
			}
			defer sink.Close()
		}
		res, err := acctbackup.Read(in, acctbackup.ReadOptions{Product: prod, Account: *account, Sink: sink})
		if err != nil {
			return err
		}
		rep := Report{
			Product: res.Product, Bundle: res.Bundle, Dumps: res.Dumps,
			Entries: res.Entries, Files: res.Files, Bytes: res.Bytes, Skipped: res.Skipped,
			Mail: res.Mail, PlannerInputs: acctbackup.PlannerInputs(res),
		}
		if sink != nil {
			fix, err := sink.NormalizeMail()
			if err != nil {
				return fmt.Errorf("preparing mailboxes: %w", err)
			}
			rep.MailFix = &fix
		} else {
			check := acctbackup.RestoreCheck(res)
			rep.Check = &check
		}
		return json.NewEncoder(stdout).Encode(rep)

	case "pack":
		prod, err := acctbackup.ParseProduct(*format)
		if err != nil || prod == acctbackup.ProductAuto {
			return errors.New("pack needs --format coco, cpanel, directadmin, hestia or cyberpanel")
		}
		raw, err := os.ReadFile(*bundlePath)
		if err != nil {
			return fmt.Errorf("--bundle: %w", err)
		}
		var b acctbackup.Bundle
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("--bundle: %w", err)
		}
		if *compress != "" && *compress != "none" {
			return errors.New("--compress takes only \"none\"")
		}
		odd := b.TidySenders()
		stats, err := acctbackup.Write(stdout, acctbackup.WriteOptions{Product: prod, Bundle: &b, HomeDir: *home, DumpDir: *dumps,
			Uncompressed: *compress == "none", TempDir: *temp})
		if err != nil {
			return err
		}
		for _, s := range odd {
			stats.Warnings = append(stats.Warnings, fmt.Sprintf("the spam filter's entry %q was left out: it is no address or domain", s))
		}
		return json.NewEncoder(os.Stderr).Encode(stats)

	case "convert":
		src, err := acctbackup.ParseProduct(*from)
		if err != nil {
			return err
		}
		dst, err := acctbackup.ParseProduct(*to)
		if err != nil || dst == acctbackup.ProductAuto {
			return errors.New("convert needs --to coco, cpanel, directadmin, hestia or cyberpanel")
		}
		return convert(stdin, stdout, src, dst, *account, *temp)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// openInput returns stdin, or a file inside the home opened through os.Root
// so the path cannot leave the home.
func openInput(stdin io.Reader, home, rel string) (io.Reader, func(), error) {
	if rel == "" {
		return stdin, func() {}, nil
	}
	if home == "" {
		return nil, nil, errors.New("--input-in-home needs --home")
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, nil, err
	}
	f, err := root.Open(filepath.ToSlash(rel))
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	return f, func() { f.Close(); root.Close() }, nil
}

func convert(in io.Reader, out io.Writer, src, dst acctbackup.Product, account, temp string) error {
	work, err := os.MkdirTemp(temp, "coco-convert-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	home, dumps := filepath.Join(work, "home"), filepath.Join(work, "dumps")
	for _, d := range []string{home, dumps} {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
	}
	sink, err := acctbackup.NewSink(home, dumps)
	if err != nil {
		return err
	}
	res, err := acctbackup.Read(in, acctbackup.ReadOptions{Product: src, Account: account, Sink: sink})
	sink.Close()
	if err != nil {
		return err
	}
	stats, err := acctbackup.Write(out, acctbackup.WriteOptions{Product: dst, Bundle: &res.Bundle, HomeDir: home, DumpDir: dumps, Now: time.Now(), TempDir: work})
	if err != nil {
		return err
	}
	for _, w := range append(res.Bundle.Warnings, stats.Warnings...) {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	for _, h := range res.Bundle.Holds {
		fmt.Fprintln(os.Stderr, "hold:", h)
	}
	return nil
}
