package acctbackup

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Mail moves as plain Maildir++ files: every folder (".Sent", ".Archive.2024"),
// message flags (in the file names) and IMAP UIDs (dovecot-uidlist) are kept,
// so mail apps do not download everything again. Dovecot's index and cache
// files are dropped: Dovecot rebuilds them, and stale copies from another
// server only cause warnings.

// MailSummary describes the mail in a backup.
type MailSummary struct {
	Mailboxes int `json:"mailboxes"`
	Folders   int `json:"folders"`  // folders besides the inboxes
	Messages  int `json:"messages"` // files in cur/ and new/
	// CacheDropped counts Dovecot index, cache and quota files left out.
	CacheDropped int `json:"cache_dropped,omitempty"`
	// Mdbox lists mailboxes stored in Dovecot's mdbox format, which is not a
	// plain file copy. They must be converted to Maildir on the old server.
	Mdbox []string `json:"mdbox,omitempty"`
	// DefaultMailbox counts messages in a cPanel account's own mailbox
	// (~/mail/cur and ~/mail/new), which has no address of its own.
	DefaultMailbox int `json:"default_mailbox,omitempty"`
}

// dovecotCache reports Dovecot files that are rebuilt from the messages.
func dovecotCache(base string, depth int) bool {
	switch base {
	case "dovecot.index", "dovecot.index.log", "dovecot.index.log.2", "dovecot.index.cache",
		"dovecot.list.index", "dovecot.list.index.log", "dovecot.list.index.log.2",
		"dovecot.mailbox.log", "dovecot.mailbox.log.2":
		return true
	case "maildirsize": // quota usage, recounted by Dovecot
		return depth == 0
	}
	return false
}

// mailTracker gathers MailSummary while entries stream by.
type mailTracker struct {
	boxes   map[string]bool
	folders map[string]bool
	mdbox   map[string]bool
	sum     MailSummary
}

// see inspects one home-relative path. It returns false for files to leave out.
func (m *mailTracker) see(rel string, regular bool) bool {
	parts := strings.Split(rel, "/")
	if len(parts) < 2 || parts[0] != "mail" {
		return true
	}
	if !strings.Contains(parts[1], ".") {
		// ~/mail/cur, ~/mail/new and ~/mail/.Folder: a cPanel account's own mailbox.
		if regular && len(parts) == 3 && (parts[1] == "cur" || parts[1] == "new") {
			m.sum.DefaultMailbox++
		}
		return true
	}
	if len(parts) < 4 {
		return true
	}
	if m.boxes == nil {
		m.boxes, m.folders, m.mdbox = map[string]bool{}, map[string]bool{}, map[string]bool{}
	}
	box := parts[1] + "/" + parts[2]
	m.boxes[box] = true
	rest := parts[3:]
	if rest[0] == "storage" || rest[0] == "mailboxes" || rest[0] == "dovecot.map.index" {
		m.mdbox[parts[2]+"@"+parts[1]] = true
	}
	depth := 0
	if strings.HasPrefix(rest[0], ".") && len(rest) > 1 {
		m.folders[box+"/"+rest[0]] = true
		rest, depth = rest[1:], 1
	}
	if !regular {
		return true
	}
	if len(rest) == 1 && dovecotCache(rest[0], depth) {
		m.sum.CacheDropped++
		return false
	}
	if len(rest) == 2 && (rest[0] == "cur" || rest[0] == "new") {
		m.sum.Messages++
	}
	return true
}

func (m *mailTracker) summary() MailSummary {
	s := m.sum
	s.Mailboxes, s.Folders = len(m.boxes), len(m.folders)
	for b := range m.mdbox {
		s.Mdbox = append(s.Mdbox, b)
	}
	sort.Strings(s.Mdbox)
	return s
}

// ---------- after unpacking ----------

// MailFix reports what NormalizeMail changed.
type MailFix struct {
	// JunkRenamed lists mailboxes whose spam folder became "Junk", the folder
	// CocoPanel's spam filter delivers to.
	JunkRenamed []string `json:"junk_renamed,omitempty"`
	// DirsCreated counts missing cur, new or tmp folders added.
	DirsCreated int `json:"dirs_created,omitempty"`
}

// Spam folder names of other panels, in the order they are tried: cPanel
// ("spam"), DirectAdmin ("INBOX.spam") and Hestia ("Spam").
var spamFolders = []string{".spam", ".INBOX.spam", ".Spam"}

// NormalizeMail prepares unpacked mailboxes for CocoPanel's Dovecot. It
// works inside the home through os.Root and runs as the account's user.
func (s *Sink) NormalizeMail() (MailFix, error) {
	var fix MailFix
	if s == nil || s.home == nil {
		return fix, nil
	}
	root := s.home
	domains, err := readDirNames(root, "mail")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fix, nil
		}
		return fix, err
	}
	for _, d := range domains {
		if !strings.Contains(d, ".") {
			continue
		}
		users, err := readDirNames(root, "mail/"+d)
		if err != nil {
			continue
		}
		for _, u := range users {
			box := "mail/" + d + "/" + u
			if fi, err := root.Lstat(box); err != nil || !fi.IsDir() {
				continue
			}
			if renamed, err := junkFolder(root, box); err != nil {
				return fix, err
			} else if renamed {
				fix.JunkRenamed = append(fix.JunkRenamed, u+"@"+d)
			}
			n, err := maildirShape(root, box)
			if err != nil {
				return fix, err
			}
			fix.DirsCreated += n
		}
	}
	return fix, nil
}

func readDirNames(root *os.Root, dir string) ([]string, error) {
	f, err := root.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// junkFolder renames the old panel's spam folder (and its subfolders) to
// .Junk when the mailbox has no .Junk yet.
func junkFolder(root *os.Root, box string) (bool, error) {
	if _, err := root.Lstat(box + "/.Junk"); err == nil {
		return false, nil
	}
	names, err := readDirNames(root, box)
	if err != nil {
		return false, err
	}
	for _, old := range spamFolders {
		found := false
		for _, n := range names {
			found = found || n == old
		}
		if !found {
			continue
		}
		for _, n := range names {
			if n == old || strings.HasPrefix(n, old+".") {
				if err := root.Rename(box+"/"+n, box+"/.Junk"+strings.TrimPrefix(n, old)); err != nil {
					return false, err
				}
			}
		}
		return true, renameSubscription(root, box+"/subscriptions", strings.TrimPrefix(old, "."))
	}
	return false, nil
}

// renameSubscription replaces the spam folder's name in Dovecot's
// subscriptions file. Dovecot subscribes Junk on its own as well.
func renameSubscription(root *os.Root, p, old string) error {
	raw, err := root.ReadFile(p)
	if err != nil {
		return nil // no subscriptions file
	}
	var out strings.Builder
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		for _, sep := range []string{"", "INBOX.", "INBOX\t", "INBOX/"} {
			for _, name := range []string{old, strings.TrimPrefix(old, "INBOX.")} {
				if line == sep+name {
					line = sep + "Junk"
				} else if strings.HasPrefix(line, sep+name+".") || strings.HasPrefix(line, sep+name+"\t") {
					line = sep + "Junk" + line[len(sep+name):]
				}
			}
		}
		out.WriteString(line + "\n")
	}
	return root.WriteFile(p, []byte(out.String()), 0o600)
}

// maildirShape adds cur, new and tmp where a backup left them out (tar
// tools often skip empty folders).
func maildirShape(root *os.Root, box string) (int, error) {
	dirs := []string{box}
	names, err := readDirNames(root, box)
	if err != nil {
		return 0, err
	}
	for _, n := range names {
		if strings.HasPrefix(n, ".") && n != "." && n != ".." {
			dirs = append(dirs, box+"/"+n)
		}
	}
	created := 0
	for _, d := range dirs {
		for _, sub := range []string{"cur", "new", "tmp"} {
			p := path.Join(d, sub)
			if _, err := root.Lstat(p); errors.Is(err, fs.ErrNotExist) {
				if err := root.Mkdir(p, 0o700); err != nil {
					return created, err
				}
				created++
			}
		}
	}
	return created, nil
}

// ---------- SpamAssassin sender lists ----------

var (
	saAddrRe = regexp.MustCompile(`^[a-z0-9!#$%&'*+/=?^_{|}~.-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
)

// MaxSenderList bounds each allow or block list.
const MaxSenderList = 500

// NormalizeSender turns an address, "@domain", "domain" or "*@domain" into
// the form the spam filter uses ("user@domain" or "@domain"). It returns ""
// for patterns it cannot represent exactly, such as "*.domain".
func NormalizeSender(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "*")
	if d, ok := strings.CutPrefix(s, "@"); ok {
		if nd, ok := normDomain(d); ok {
			return "@" + nd
		}
		return ""
	}
	if strings.Contains(s, "@") {
		if strings.ContainsAny(s, "*?") || !saAddrRe.MatchString(s) {
			return ""
		}
		return s
	}
	if nd, ok := normDomain(s); ok {
		return "@" + nd
	}
	return ""
}

// TidySenders brings the sender lists into their normal form, so that an odd
// entry does not stop a backup, and returns the entries it had to leave out.
func (b *Bundle) TidySenders() (dropped []string) {
	for _, list := range []*[]string{&b.MailAllow, &b.MailBlock} {
		var kept []string
		for _, s := range *list {
			if n := NormalizeSender(s); n == "" || len(kept) == MaxSenderList {
				dropped = append(dropped, s)
			} else if !slices.Contains(kept, n) {
				kept = append(kept, n)
			}
		}
		*list = kept
	}
	return dropped
}

// parseSpamAssassinPrefs reads whitelist/welcomelist and blacklist/blocklist
// entries from a SpamAssassin user_prefs file.
func parseSpamAssassinPrefs(text string, b *Bundle) {
	allow, block := map[string]bool{}, map[string]bool{}
	var skipped []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		var into map[string]bool
		remove := false
		args := f[1:]
		switch strings.ToLower(f[0]) {
		case "whitelist_from", "welcomelist_from", "whitelist_auth", "welcomelist_auth", "def_whitelist_from", "def_welcomelist_from":
			into = allow
		case "whitelist_from_rcvd", "welcomelist_from_rcvd", "def_whitelist_from_rcvd", "def_welcomelist_from_rcvd":
			into, args = allow, f[1:2] // the second word is the relay
		case "blacklist_from", "blocklist_from":
			into = block
		case "unwhitelist_from", "unwelcomelist_from":
			into, remove = allow, true
		case "unblacklist_from", "unblocklist_from":
			into, remove = block, true
		case "required_score", "required_hits":
			b.warn("SpamAssassin required score %s was not carried over; CocoPanel uses its spam slider", f[1])
			continue
		default:
			continue
		}
		for _, a := range args {
			n := NormalizeSender(a)
			if n == "" {
				skipped = append(skipped, a)
				continue
			}
			if remove {
				delete(into, n)
			} else {
				into[n] = true
			}
		}
	}
	for n := range allow {
		if block[n] {
			delete(allow, n) // blocking wins, as in SpamAssassin
		}
	}
	b.MailAllow = mergeSenders(b.MailAllow, allow)
	b.MailBlock = mergeSenders(b.MailBlock, block)
	if len(skipped) > 0 {
		if len(skipped) > 5 {
			skipped = append(skipped[:5], "...")
		}
		b.warn("SpamAssassin sender patterns that match subdomains or wildcards were not carried over: %s", strings.Join(skipped, " "))
	}
}

func mergeSenders(have []string, add map[string]bool) []string {
	set := map[string]bool{}
	for _, s := range have {
		set[s] = true
	}
	for s := range add {
		set[s] = true
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > MaxSenderList {
		out = out[:MaxSenderList]
	}
	return out
}
