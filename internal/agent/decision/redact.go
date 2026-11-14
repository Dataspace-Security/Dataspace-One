package decision

import (
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// redactPlaceholder replaces a match no detector produced a mask for. Content
// redaction cannot make the same trade evidence capture does -- skip what has
// no mask, count what does -- because skipping here means the raw value ships
// anyway. Every match must lose its text, masked or not.
const redactPlaceholder = "[redacted]"

// redactContent returns raw with every match's span replaced, either by the
// detector's own mask or, failing that, by a generic placeholder.
//
// Offsets and lengths come from the same detection.Result the policy evaluator
// just matched on, so what this removes is exactly what the verdict was
// about -- not a second, independently drifting notion of "sensitive". A match
// that no longer fits raw (stale offsets from a caller passing the wrong
// string) is skipped rather than panicking: a redaction that misses one span
// is a smaller failure than one that corrupts the whole message.
func redactContent(raw string, matches []detection.Match) string {
	if len(matches) == 0 {
		return raw
	}

	ordered := make([]detection.Match, len(matches))
	copy(ordered, matches)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })

	var b strings.Builder
	b.Grow(len(raw))
	pos := 0
	for _, m := range ordered {
		if m.Offset < pos || m.Length <= 0 || m.Offset+m.Length > len(raw) {
			// Before the last write, negative or zero length, or past the end
			// of the string: overlapping detectors on the same span, or a
			// caller handing this stale offsets. Leave it for whatever already
			// covered that range, or for the trailing copy below.
			continue
		}
		b.WriteString(raw[pos:m.Offset])
		if m.Redacted != "" {
			b.WriteString(m.Redacted)
		} else {
			b.WriteString(redactPlaceholder)
		}
		pos = m.Offset + m.Length
	}
	b.WriteString(raw[pos:])
	return b.String()
}
