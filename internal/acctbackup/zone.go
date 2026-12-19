package acctbackup

import (
	"regexp"
	"strconv"
	"strings"
)

// Hestia and CyberPanel keep DNS records one by one, not as zone files, so
// their writers read the bundle's zones (BIND master files) record by record.

// zoneRecord is one resource record. Names are absolute, in lower case and
// without the final dot.
type zoneRecord struct {
	Name string
	TTL  uint32
	Type string   // upper case
	Data []string // rdata words; quoted strings keep their quotes
	// origin is the $ORIGIN relative names in Data are below.
	origin string
}

// zoneFile is a parsed master file.
type zoneFile struct {
	Origin  string
	TTL     uint32 // $TTL, or the SOA minimum when there is none; 0 if neither
	Records []zoneRecord
	// Skipped lists lines that could not be read, shortened for messages.
	Skipped []string
}

type zoneLine struct {
	words []string
	blank bool   // began with white space: the owner is the previous one
	raw   string // the first physical line, for messages
}

// zoneLines splits master-file text into logical lines: comments are
// dropped, parentheses join lines and a quoted string is one word, quotes
// included.
func zoneLines(text string) []zoneLine {
	var out []zoneLine
	var cur zoneLine
	depth, lineStart := 0, 0
	atStart := true
	flush := func(end int) {
		if len(cur.words) > 0 {
			raw := text[lineStart:end]
			if i := strings.IndexByte(raw, '\n'); i >= 0 {
				raw = raw[:i]
			}
			cur.raw = clip(strings.TrimSpace(raw))
			out = append(out, cur)
		}
		cur = zoneLine{}
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\n':
			if depth == 0 {
				flush(i)
				atStart, lineStart = true, i+1
			}
			i++
			continue
		case c == ';':
			for i < len(text) && text[i] != '\n' {
				i++
			}
			continue
		case c == ' ' || c == '\t' || c == '\r':
			if atStart && len(cur.words) == 0 {
				cur.blank = true
			}
			atStart = false
			i++
			continue
		case c == '(':
			depth++
			i++
		case c == ')':
			if depth > 0 {
				depth--
			}
			i++
		case c == '"':
			j := i + 1
			for j < len(text) && text[j] != '"' {
				if text[j] == '\\' && j+1 < len(text) {
					j++
				}
				j++
			}
			if j >= len(text) {
				j = len(text) - 1
			}
			cur.words = append(cur.words, text[i:j+1])
			i = j + 1
		default:
			j := i
			for j < len(text) && !strings.ContainsRune(" \t\r\n;()\"", rune(text[j])) {
				if text[j] == '\\' && j+1 < len(text) {
					j++
				}
				j++
			}
			cur.words = append(cur.words, text[i:j])
			i = j
		}
		atStart = false
	}
	flush(len(text))
	return out
}

var zoneTypeRe = regexp.MustCompile(`^[A-Z][A-Z0-9-]{0,15}$`)

// zoneTTL reads a TTL: seconds, or BIND's units (1h30m, 2d, 1w).
func zoneTTL(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return uint32(n), n <= 2147483647
	}
	var total, num uint64
	digits := false
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= '0' && r <= '9':
			num, digits = num*10+uint64(r-'0'), true
		case digits && strings.ContainsRune("smhdw", r):
			unit := map[rune]uint64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}[r]
			total += num * unit
			num, digits = 0, false
		default:
			return 0, false
		}
		if total > 2147483647 || num > 2147483647 {
			return 0, false
		}
	}
	if digits {
		return 0, false
	}
	return uint32(total), true
}

func zoneClass(s string) bool {
	switch strings.ToUpper(s) {
	case "IN", "CH", "HS", "CS":
		return true
	}
	return false
}

// zoneName makes a name absolute: "@" is the origin, a name without the
// final dot is below it.
func zoneName(name, origin string) string {
	switch {
	case name == "@":
		return origin
	case strings.HasSuffix(name, "."):
		return strings.ToLower(strings.TrimSuffix(name, "."))
	case origin == "":
		return strings.ToLower(name)
	}
	return strings.ToLower(name) + "." + origin
}

// relName returns name relative to the zone ("@" for its apex), or false
// for a name outside it.
func relName(name, zone string) (string, bool) {
	if name == zone {
		return "@", true
	}
	if rest, ok := strings.CutSuffix(name, "."+zone); ok && rest != "" {
		return rest, true
	}
	return "", false
}

// parseZone reads the master file of the zone dom. $INCLUDE, $GENERATE and
// lines it cannot read are listed in Skipped.
func parseZone(dom, text string) zoneFile {
	z := zoneFile{Origin: dom}
	origin := dom
	haveTTL := false
	var lastOwner string
	var lastTTL uint32
	for _, l := range zoneLines(text) {
		w := l.words
		if strings.HasPrefix(w[0], "$") {
			switch strings.ToUpper(w[0]) {
			case "$ORIGIN":
				if len(w) >= 2 {
					origin = zoneName(w[1], origin)
					continue
				}
			case "$TTL":
				if len(w) >= 2 {
					if t, ok := zoneTTL(w[1]); ok {
						z.TTL, haveTTL = t, true
						continue
					}
				}
			}
			z.Skipped = append(z.Skipped, l.raw)
			continue
		}
		i, owner := 0, lastOwner
		if !l.blank {
			owner, i = zoneName(w[0], origin), 1
		}
		var ttl uint32
		haveRecTTL, badClass := false, false
		for k := 0; k < 2 && i < len(w); k++ {
			if t, ok := zoneTTL(w[i]); ok && !haveRecTTL {
				ttl, haveRecTTL = t, true
				i++
			} else if zoneClass(w[i]) {
				badClass = badClass || !strings.EqualFold(w[i], "IN")
				i++
			}
		}
		if owner == "" || badClass || i >= len(w) || !zoneTypeRe.MatchString(strings.ToUpper(w[i])) {
			z.Skipped = append(z.Skipped, l.raw)
			continue
		}
		typ, data := strings.ToUpper(w[i]), w[i+1:]
		if typ == "SOA" && !haveTTL && len(data) >= 7 {
			if t, ok := zoneTTL(data[6]); ok {
				z.TTL, haveTTL = t, true
			}
		}
		if !haveRecTTL {
			ttl = lastTTL
			if haveTTL {
				ttl = z.TTL
			}
		}
		lastOwner, lastTTL = owner, ttl
		z.Records = append(z.Records, zoneRecord{Name: owner, TTL: ttl, Type: typ, Data: data, origin: origin})
	}
	return z
}

// target makes a name in the record's data absolute, with the final dot.
func (r zoneRecord) target(name string) string {
	return zoneName(name, r.origin) + "."
}

// txtStrings returns the character strings of TXT data, without quotes;
// escapes stay as they are.
func txtStrings(data []string) []string {
	out := make([]string, 0, len(data))
	for _, w := range data {
		if len(w) >= 2 && w[0] == '"' && w[len(w)-1] == '"' {
			w = w[1 : len(w)-1]
		}
		out = append(out, w)
	}
	return out
}

// quoteTXT renders character strings as quoted TXT data.
func quoteTXT(parts []string) string {
	q := make([]string, len(parts))
	for i, p := range parts {
		q[i] = `"` + p + `"`
	}
	return strings.Join(q, " ")
}

// apex returns the records of type typ at the zone's apex.
func (z zoneFile) apex(typ string) []zoneRecord {
	var out []zoneRecord
	for _, r := range z.Records {
		if r.Name == z.Origin && r.Type == typ && len(r.Data) > 0 {
			out = append(out, r)
		}
	}
	return out
}
