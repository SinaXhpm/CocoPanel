// Package migration provides bounded, unprivileged cPanel and DirectAdmin archive
// inspection, compatibility dry-run planning, and secret-free round-trip exports.
package migration

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	MaxArchiveUploadBytes = 24 << 20  // 24 MiB compressed upload cap for control-plane staging
	MaxArchiveEntries     = 50_000    // bounded entry count to resist tar bombs
	MaxArchiveTotalBytes  = 128 << 20 // bounded total decompressed inspection bytes
	MaxMetadataFileBytes  = 512 << 10 // per-metadata-file read limit
)

// ArchiveInputs holds validated metadata files and safe relative tree paths read from an archive.
type ArchiveInputs struct {
	Product     string            `json:"product,omitempty"` // optional override: cpanel | directadmin
	VersionHint string            `json:"version_hint,omitempty"`
	Files       map[string]string `json:"files,omitempty"`
	TreePaths   []string          `json:"tree_paths,omitempty"`
	Apps        []MigratedApp     `json:"apps,omitempty"`
	// Names only: domains with settings of their own, mailboxes with filters,
	// and folders of Git repositories.
	Sites       []string `json:"sites,omitempty"`
	MailFilters []string `json:"mail_filters,omitempty"`
	GitRepos    []string `json:"git_repos,omitempty"`
	EntriesRead int      `json:"entries_read"`
	TotalBytes  int64    `json:"total_bytes"`
	// Warnings and Holds come from a reader that parsed the backup itself
	// (internal/acctbackup): what it could not carry over. The planner adds
	// them to its report.
	Warnings []string `json:"warnings,omitempty"`
	Holds    []string `json:"holds,omitempty"`
}

func validateSafeArchivePath(raw string, isDirectory bool) (string, []string, error) {
	if raw == "" || len(raw) > 1024 || strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, '\\') || strings.ContainsRune(raw, '\x00') {
		return "", nil, errors.New("archive entry uses empty, oversized, absolute, backslash, or NUL path")
	}
	if filepath.VolumeName(raw) != "" {
		return "", nil, errors.New("archive entry uses drive/volume prefix")
	}
	trimmed := strings.TrimSuffix(raw, "/")
	var parts []string
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", nil, errors.New("archive entry attempts path traversal via '..'")
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 && !isDirectory {
		return "", nil, errors.New("archive entry resolves to empty path")
	}
	return strings.Join(parts, "/"), parts, nil
}

func validateSymlinkTarget(entryParts []string, target string) error {
	if target == "" || strings.HasPrefix(target, "/") || strings.ContainsRune(target, '\\') || strings.ContainsRune(target, '\x00') {
		return errors.New("symlink target is empty, absolute, or unsafe")
	}
	depth := len(entryParts) - 1
	for _, seg := range strings.Split(target, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			depth--
			if depth < 0 {
				return errors.New("symlink target escapes archive staging root")
			}
		} else {
			depth++
		}
	}
	return nil
}

func stripWrapperPrefix(normPath string) string {
	if strings.HasPrefix(normPath, "cpmove-") || strings.HasPrefix(normPath, "backup-") {
		if _, rest, ok := strings.Cut(normPath, "/"); ok && rest != "" {
			return rest
		}
	}
	return normPath
}

func isMetadataPath(normPath string) bool {
	rel := stripWrapperPrefix(normPath)
	exact := map[string]bool{
		"version":              true,
		"shadow":               true,
		"shell":                true,
		"addons":               true,
		"pds":                  true,
		"sds":                  true,
		"sds2":                 true,
		"proftpdpasswd":        true,
		"mysql_grants.txt":     true,
		"ssh_keys":             true,
		".ssh/authorized_keys": true,
		"backup/user.conf":     true,
		"backup/user.passwd":   true,
		"backup/shadow":        true,
		"backup/domains.list":  true,
		"backup/ftp.passwd":    true,
		"backup/crontab.conf":  true,
		"backup/ssh_keys":      true,
	}
	if exact[rel] {
		return true
	}
	prefixes := []string{"cp/", "userdata/", "dnszones/", "va/", "sslcerts/", "sslkeys/", "cron/"}
	for _, p := range prefixes {
		if strings.HasPrefix(rel, p) && !strings.HasSuffix(rel, "/") {
			return true
		}
	}
	if rest, ok := cpanelMailboxMember(rel); ok {
		domain, name, _ := strings.Cut(rest, "/")
		_, err := normalizeDomain(domain)
		return err == nil && (name == "shadow" || name == "quota")
	}
	if strings.HasPrefix(rel, "backup/") {
		base := path.Base(rel)
		return base == "domain.conf" || base == "subdomains.list" || base == "pointers.list" ||
			base == "domain.db" || base == "email.passwd" || base == "email.quota" ||
			base == "aliases" || base == "ftp.passwd" || base == "domain.cert" || base == "domain.key"
	}
	return false
}

func cpanelMailboxMember(rel string) (string, bool) {
	return strings.CutPrefix(strings.TrimPrefix(rel, "homedir/"), "etc/")
}

// InspectTarArchive safely scans gzip, zstd, or plain tar cPanel/DirectAdmin
// backup archive inside bounded memory, rejecting hostile traversal, links, and device entries.
func InspectTarArchive(raw []byte) (ArchiveInputs, error) {
	return inspectTarArchive(raw, "")
}

func inspectTarArchive(raw []byte, wrapper string) (ArchiveInputs, error) {
	out := ArchiveInputs{Files: make(map[string]string)}
	if len(raw) == 0 || len(raw) > MaxArchiveUploadBytes {
		return out, fmt.Errorf("archive payload empty or exceeds %d MiB staging limit", MaxArchiveUploadBytes>>20)
	}
	var reader io.Reader = bytes.NewReader(raw)
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return out, errors.New("corrupt gzip archive stream")
		}
		defer gz.Close()
		reader = gz
	} else if bytes.HasPrefix(raw, []byte{0x28, 0xb5, 0x2f, 0xfd}) {
		z, err := zstd.NewReader(reader, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxArchiveTotalBytes))
		if err != nil {
			return out, err
		}
		defer z.Close()
		reader = z
	}
	stream := &io.LimitedReader{R: reader, N: MaxArchiveTotalBytes + 1}
	tr := tar.NewReader(stream)
	treeSet := make(map[string]struct{})
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return out, fmt.Errorf("malformed tar stream: %w", err)
		}
		out.EntriesRead++
		if out.EntriesRead > MaxArchiveEntries {
			return out, errors.New("archive entry count exceeds safety limit")
		}
		if hdr.Size < 0 {
			return out, errors.New("archive entry reports negative size")
		}
		out.TotalBytes += hdr.Size
		if out.TotalBytes > MaxArchiveTotalBytes {
			return out, errors.New("archive uncompressed size exceeds safety limit")
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeXHeader {
			continue
		}
		cleanPath, parts, err := validateSafeArchivePath(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil {
			return out, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg, tar.TypeRegA:
			if wrapper != "" {
				var ok bool
				cleanPath, ok = strings.CutPrefix(cleanPath, wrapper+"/")
				if !ok {
					return out, errors.New("mixed cPanel archive roots")
				}
			}
			treeSet[cleanPath] = struct{}{}
			if isMetadataPath(cleanPath) {
				if hdr.Size > MaxMetadataFileBytes {
					return out, fmt.Errorf("metadata file %s exceeds %d KiB limit", cleanPath, MaxMetadataFileBytes>>10)
				}
				buf, err := io.ReadAll(io.LimitReader(tr, MaxMetadataFileBytes+1))
				if err != nil || len(buf) > MaxMetadataFileBytes {
					return out, fmt.Errorf("failed reading metadata member %s", cleanPath)
				}
				if _, exists := out.Files[cleanPath]; exists {
					return out, fmt.Errorf("duplicate archive metadata member %s", cleanPath)
				}
				out.Files[cleanPath] = string(buf)
			}
		case tar.TypeSymlink:
			if err := validateSymlinkTarget(parts, hdr.Linkname); err != nil {
				return out, err
			}
		case tar.TypeLink:
			return out, fmt.Errorf("archive hardlink %s rejected for security isolation", cleanPath)
		default:
			return out, fmt.Errorf("archive special entry %s (type %v) rejected", cleanPath, hdr.Typeflag)
		}
	}
	// Read through the compression trailer to verify checksums even when tar
	// has already encountered its end markers.
	if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
		return out, errors.New("damaged or oversized archive stream")
	}
	if wrapper == "" {
		for p := range treeSet {
			account, rest, ok := strings.Cut(p, "/")
			if ok && accountRe.MatchString(account) && rest == "cp/"+account {
				return inspectTarArchive(raw, account)
			}
		}
	}
	if len(out.Files) == 0 && len(treeSet) == 0 {
		return out, errors.New("archive contains no valid members")
	}
	out.TreePaths = make([]string, 0, len(treeSet))
	for p := range treeSet {
		out.TreePaths = append(out.TreePaths, p)
	}
	sort.Strings(out.TreePaths)
	return out, nil
}
