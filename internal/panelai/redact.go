package panelai

import (
	"regexp"
	"strings"
)

// redactedMark replaces secrets in what tools return. edit_file and
// write_file refuse text that holds it, so a masked file is never written
// back over its real secrets.
const redactedMark = "[redacted]"

var (
	// A private key in PEM or OpenSSH form, whole.
	pemKey = regexp.MustCompile(`(?s)-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	// name = value, name: value, 'name' => 'value' and define('NAME',
	// 'value') where the name says it holds a secret. The value is quoted
	// or runs to the next space or separator.
	secretAssign = regexp.MustCompile(`(?i)(\b[\w.-]*(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|salt|app[_-]?key|credential|dsn)[\w.-]*['"]?[ \t]*(?:=>|:=|=|:|,)[ \t]*)('(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|[^\s'",;&}#)\]]+)`)
	// user:password@ in a URL.
	urlPassword = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^\s:/@'"]+:)([^\s@/'"]+)(@)`)
	// Well-known token shapes.
	knownTokens = regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9_-]{32,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})`)
)

// Redact masks passwords, keys and tokens in text a tool returns, so they
// do not reach the AI provider. It errs on the side of masking: a value that
// only looks like a secret is masked too. Booleans, numbers and empty
// values are kept, so "password_set": true still reads.
func Redact(s string) string {
	s = pemKey.ReplaceAllString(s, redactedMark+" private key")
	s = secretAssign.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretAssign.FindStringSubmatch(m)
		name, value := sub[1], sub[2]
		inner, quote := value, ""
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') {
			inner, quote = value[1:len(value)-1], value[:1]
		}
		if keepValue(inner) || strings.HasPrefix(inner, "[redacted") {
			return m
		}
		return name + quote + redactedMark + quote
	})
	s = urlPassword.ReplaceAllString(s, "${1}"+redactedMark+"${3}")
	return knownTokens.ReplaceAllString(s, redactedMark)
}

func keepValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "true", "false", "null", "nil", "none", "yes", "no", "on", "off", "[]", "{}":
		return true
	}
	// A number, or a reference to somewhere else that holds the secret
	// (env('DB_PASSWORD'), getenv(...), $_ENV[...], ${VAR}).
	if strings.Trim(v, "0123456789.-") == "" {
		return true
	}
	lower := strings.ToLower(v)
	return strings.HasPrefix(lower, "env(") || strings.HasPrefix(lower, "getenv(") ||
		strings.HasPrefix(v, "$_ENV") || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "process.env")
}
