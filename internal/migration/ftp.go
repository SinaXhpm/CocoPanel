package migration

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/adios-panel/adiospanel/internal/agentclient"
)

var ftpLogin = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)
var ftpPathSegment = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

func migrationFTPHome(home, account string) (string, bool) {
	home = strings.TrimRight(home, "/")
	home = strings.TrimSuffix(home, "/.")
	for _, root := range []string{"/home/", "/home2/", "/var/www/vhosts/"} {
		if home == root+account {
			return ".", true
		}
		if rel, ok := strings.CutPrefix(home, root+account+"/"); ok {
			home = rel
			break
		}
	}
	if home == "." {
		return home, true
	}
	if len(home) > 512 {
		return "", false
	}
	for _, part := range strings.Split(home, "/") {
		if !ftpPathSegment.MatchString(part) || part == "." || part == ".." {
			return "", false
		}
	}
	return home, true
}

func migrationFTPFields(line string) (login, hash, home string) {
	if user, fields, ok := strings.Cut(line, "=passwd="); ok {
		hash, options, _ := strings.Cut(fields, "&")
		for _, option := range strings.Split(options, "&") {
			if dir, ok := strings.CutPrefix(option, "path="); ok {
				if home != "" {
					return user, hash, ""
				}
				home = dir
			}
		}
		return user, hash, home
	}
	cols := strings.Split(line, ":")
	if len(cols) < 2 {
		return "", "", ""
	}
	if len(cols) >= 6 {
		home = cols[5]
	} else if len(cols) == 3 {
		home, _ = strings.CutPrefix(cols[2], "path=")
	}
	return cols[0], cols[1], home
}

func readMigrationFTP(account, domain, records string, out *[]agentclient.FTPAccountSpec, holds, warnings *[]string) {
	for _, line := range strings.Split(records, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		login, hash, home := migrationFTPFields(line)
		login = strings.TrimSpace(login)
		if login != "" && domain != "" && !strings.Contains(login, "@") {
			login += "@" + domain
		}
		if !ftpLogin.MatchString(login) || login == "root" || login == "anonymous" || login == "ftp" {
			*holds = append(*holds, "Invalid FTP login in source metadata")
			continue
		}
		hash = strings.TrimSpace(hash)
		legacy, ok := modularCrypt(hash)
		if !ok {
			*holds = append(*holds, fmt.Sprintf("FTP login %s has an unsupported or disabled credential", login))
			continue
		}
		rel, ok := migrationFTPHome(home, account)
		if !ok {
			*holds = append(*holds, fmt.Sprintf("FTP login %s requires review of its home directory", login))
			continue
		}
		spec := agentclient.FTPAccountSpec{Username: login, PasswordHash: hash, RelHome: rel}
		seen := false
		for _, prev := range *out {
			if prev.Username == login {
				seen = true
				if prev != spec {
					*holds = append(*holds, "Conflicting FTP records for "+login)
				}
				break
			}
		}
		if seen {
			continue
		}
		if len(*out) >= 256 {
			*holds = append(*holds, "FTP login count exceeds the destination limit")
			return
		}
		if legacy {
			*warnings = append(*warnings, "FTP login "+login+" uses a legacy password hash")
		}
		*out = append(*out, spec)
	}
}
