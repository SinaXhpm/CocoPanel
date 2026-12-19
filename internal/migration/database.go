package migration

import (
	"net/netip"
	"regexp"
	"strings"
)

var dbSuffix = regexp.MustCompile(`^[a-z0-9_]+$`)
var mariaDBHash = regexp.MustCompile(`^(\*[0-9A-Fa-f]{40}|[A-Za-z0-9./]{43})$`)

// PostgreSQL password hashes as pg_authid keeps them. PostgreSQL takes any
// other string, an MD5 hash in capitals among them, as a password to hash.
var (
	pgSCRAMHash = regexp.MustCompile(`^SCRAM-SHA-256\$[1-9][0-9]{0,9}:[A-Za-z0-9+/]+={0,2}\$[A-Za-z0-9+/]+={0,2}:[A-Za-z0-9+/]+={0,2}$`)
	pgMD5Hash   = regexp.MustCompile(`^md5[0-9a-f]{32}$`)
)

func validDBIdentifier(account, name string) bool {
	suffix, ok := strings.CutPrefix(name, strings.ReplaceAll(account, "-", "_")+"_")
	return ok && len(name) <= 63 && dbSuffix.MatchString(suffix)
}

func validDBHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	_, err := netip.ParsePrefix(host)
	return err == nil
}

// Inspect member names only. Native dumps and grant scripts require a separate restore.
func nativeDatabaseHold(inputs ArchiveInputs, product, account string) string {
	check := func(member string) bool {
		rel := stripWrapperPrefix(member)
		dir, name, _ := strings.Cut(rel, "/")
		if strings.Contains(name, "/") {
			return false
		}
		if product == "cpanel" {
			return rel == "mysql.sql" || dir == "mysql" && strings.HasSuffix(name, ".sql") ||
				dir == "psql" && (strings.HasSuffix(name, ".sql") || strings.HasSuffix(name, ".tar"))
		}
		return dir == "backup" && (strings.HasSuffix(name, ".sql") ||
			strings.HasPrefix(name, account+"_") && (strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".dump.log")))
	}
	for _, name := range inputs.TreePaths {
		if check(name) {
			return "Native database backup members require a separate restore and verification"
		}
	}
	for name := range inputs.Files {
		if check(name) {
			return "Native database backup members require a separate restore and verification"
		}
	}
	return ""
}
