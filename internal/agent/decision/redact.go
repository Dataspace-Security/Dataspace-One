package decision

import (
	"sort"
	"strconv"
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
	return rewriteSpans(raw, matches, func(m detection.Match) string {
		if m.Redacted != "" {
			return m.Redacted
		}
		return redactPlaceholder
	})
}

// redactTyped is redactContent for a prompt to an AI assistant: every match
// becomes a typed, numbered placeholder -- "[AADHAAR-1]", "[CARD-2]" --
// instead of a mask.
//
// A mask is the right thing in a paste a person will read; it is the wrong
// thing in a prompt. "Summarise XXXX-XXXX-1234's account" reads to a model as
// a value to reason about or reconstruct; "[CARD-1]" reads as a slot it
// should leave alone and refer back to, which is what keeps the answer
// useful. The same value twice gets the same number, so "[CARD-1] paid
// [CARD-2] and [CARD-1] again" still says who paid whom. Numbering is per
// prompt and per type, in order of appearance; the values behind it are
// compared here, in memory, and never kept.
func redactTyped(raw string, matches []detection.Match) string {
	numbers := map[string]map[string]int{} // tag -> value -> number
	return rewriteSpans(raw, matches, func(m detection.Match) string {
		tag := detection.PlaceholderTag(m.Detector)
		value := raw[m.Offset : m.Offset+m.Length]
		seen := numbers[tag]
		if seen == nil {
			seen = map[string]int{}
			numbers[tag] = seen
		}
		n, ok := seen[value]
		if !ok {
			n = len(seen) + 1
			seen[value] = n
		}
		return "[" + tag + "-" + strconv.Itoa(n) + "]"
	})
}

// rewriteSpans replaces every in-range, non-overlapping match in raw with
// what replacement says, in offset order. Shared by both kinds of redaction
// so the rules about stale and overlapping spans are written once.
func rewriteSpans(raw string, matches []detection.Match, replacement func(detection.Match) string) string {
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
		b.WriteString(replacement(m))
		pos = m.Offset + m.Length
	}
	b.WriteString(raw[pos:])
	return b.String()
}
