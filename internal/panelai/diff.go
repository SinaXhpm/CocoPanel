package panelai

import (
	"fmt"
	"strings"
)

const (
	diffContext  = 3
	diffMaxLines = 400
)

// Diff shows what a change does to a text file, in the unified format:
// the lines before and after the first and last line that differ, with a
// few lines around them. Edits are usually in one place, so this is short;
// changes far apart show the lines between them too. Long diffs are cut.
func Diff(name, before, after string) string {
	if before == after {
		return ""
	}
	a, b := splitLines(before), splitLines(after)
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	start := max(pre-diffContext, 0)
	aEnd, bEnd := len(a)-suf, len(b)-suf
	tail := min(suf, diffContext)

	var out strings.Builder
	from := "a/" + name
	if before == "" {
		from = "/dev/null"
	}
	fmt.Fprintf(&out, "--- %s\n+++ b/%s\n", from, name)
	fmt.Fprintf(&out, "@@ -%s +%s @@\n", hunkRange(start, aEnd+tail, len(a)), hunkRange(start, bEnd+tail, len(b)))
	lines := 0
	write := func(prefix, line string) bool {
		if lines >= diffMaxLines {
			return false
		}
		out.WriteString(prefix + line + "\n")
		lines++
		return true
	}
	ok := true
	for i := start; i < pre && ok; i++ {
		ok = write(" ", a[i])
	}
	for i := pre; i < aEnd && ok; i++ {
		ok = write("-", a[i])
	}
	for i := pre; i < bEnd && ok; i++ {
		ok = write("+", b[i])
	}
	for i := aEnd; i < aEnd+tail && ok; i++ {
		ok = write(" ", a[i])
	}
	if !ok {
		fmt.Fprintf(&out, "[the diff is longer than %d lines; the rest is not shown]\n", diffMaxLines)
	}
	return out.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// hunkRange is a unified diff's "start,count" (1-based).
func hunkRange(start, end, total int) string {
	end = min(end, total)
	n := end - start
	if n <= 0 {
		return fmt.Sprintf("%d,0", start)
	}
	return fmt.Sprintf("%d,%d", start+1, n)
}
