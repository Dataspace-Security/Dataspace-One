package detection

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// requiredLiteral returns the longest case-sensitive literal that every
// match of re must contain, or "" when there is none. Sound by construction:
// it only looks through nodes that must match at least once (concatenation,
// capture, +, {n,} with n >= 1) and never into alternation, optional or
// case-folded parts.
func requiredLiteral(re *regexp.Regexp) string {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return ""
	}
	return mustContain(tree.Simplify())
}

func mustContain(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		if re.Flags&syntax.FoldCase != 0 {
			return ""
		}
		return string(re.Rune)
	case syntax.OpCapture, syntax.OpPlus:
		return mustContain(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return mustContain(re.Sub[0])
		}
	case syntax.OpConcat:
		best := ""
		for _, sub := range re.Sub {
			if l := mustContain(sub); len(l) > len(best) {
				best = l
			}
		}
		return best
	}
	return ""
}

// window is what windowed matching needs to know about one candidate regex:
// every match contains at least one byte of need, and is at most maxLen bytes
// long. Set only when both are provable from the syntax tree and the regex
// uses nothing whose meaning depends on more than the one byte either side of
// a window: ASCII-only character classes, \b and \B, no line or text anchors.
type window struct {
	ok     bool
	need   [256]bool
	maxLen int
	// runs is set instead of maxLen for a regex of unbounded length: every
	// byte of a match is in allow, so a match lies inside one maximal run of
	// allowed bytes that also holds a needed byte.
	runs  bool
	allow [256]bool
	// prefix is set when every match starts with one of lits (after an
	// optional \b): matches are tried anchored at each occurrence, in order.
	prefix   bool
	lits     []string // lower case when fold
	fold     bool
	wb       bool
	anchored *regexp.Regexp
	// split marks the bytes no match can contain that are also not word
	// bytes: text may be cut just after any of them without changing a single
	// match (findChunked). chunk is set when there is at least one.
	split [256]bool
	chunk bool
}

func windowOf(re *regexp.Regexp) window {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return window{}
	}
	tree = tree.Simplify()
	if w, ok := prefixWindow(re, tree); ok {
		return w
	}
	need, ok := requiredBytes(tree)
	if !ok {
		return window{}
	}
	minLen, maxLen, ascii := lengths(tree)
	if !ascii || minLen < 1 || maxLen < 1 || maxLen > 512 {
		return runsWindow(tree, need)
	}
	n := 0
	for _, b := range need {
		if b {
			n++
		}
	}
	if n == 0 || n > 96 {
		return window{}
	}
	w := window{ok: true, need: need, maxLen: maxLen}
	if allow, ok := allowedBytes(tree); ok {
		w.split, w.chunk = splitBytes(allow)
	}
	return w
}

// splitBytes is every byte that is neither allowed in a match nor a word
// byte, and whether there is any.
func splitBytes(allow [256]bool) (split [256]bool, any bool) {
	for b := range 256 {
		if !allow[b] && !isWordByte(byte(b)) {
			split[b], any = true, true
		}
	}
	return split, any
}

// chunkBytes is the size findChunked aims for. Go's regexp runs a pattern
// with its backtracker, several times faster than its general matcher, only
// on input short enough for the backtracker's visited set; a couple of
// kilobytes is under that limit for every built-in detector.
const chunkBytes = 512

// findChunked returns exactly re.FindAllStringIndex(text, -1), computed over
// pieces of about chunkBytes each.
//
// Each piece ends just after a split byte (w.split): a byte no match can
// contain and that is not a word byte. Because no match can contain it, no
// match crosses a cut, and the search of one piece cannot be affected by the
// matches of another. Because it is not a word byte, \b and \B see the same
// thing at a piece's edges -- the start or end of input counts as a non-word
// neighbour -- as they see in the whole text, and the windowed patterns have
// no other anchors (lengths, allowedBytes). So every match, and the order of
// leftmost-first matching between them, is unchanged.
//
// It is what findWindowed and findRuns fall back to when windows would cover
// most of the text: text dense with the bytes a detector needs -- a
// spreadsheet column of identifiers -- which used to be searched whole, by
// the slow matcher, once per detector. On a 256 KB customer extract that was
// most of the PRD's 100 ms inline decision budget.
func findChunked(re *regexp.Regexp, split *[256]bool, text string) [][]int {
	n := len(text)
	var out [][]int
	for start := 0; start < n; {
		end := start + chunkBytes
		if end >= n {
			end = n
		} else {
			for end < n && !split[text[end-1]] {
				end++
			}
		}
		for _, loc := range re.FindAllStringIndex(text[start:end], -1) {
			out = append(out, []int{loc[0] + start, loc[1] + start})
		}
		start = end
	}
	return out
}

// lengths returns the shortest and longest match in bytes (max -1: unbounded)
// and whether the node is windowable (ASCII-only, no anchors but \b and \B).
func lengths(re *syntax.Regexp) (min, max int, ok bool) {
	switch re.Op {
	case syntax.OpEmptyMatch:
		return 0, 0, true
	case syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0, 0, true
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r > 0x7f {
				return 0, 0, false
			}
		}
		return len(re.Rune), len(re.Rune), true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] > 0x7f {
				return 0, 0, false
			}
		}
		return 1, 1, true
	case syntax.OpCapture:
		return lengths(re.Sub[0])
	case syntax.OpConcat:
		total, mx := 0, 0
		for _, s := range re.Sub {
			a, b, ok := lengths(s)
			if !ok {
				return 0, 0, false
			}
			total += a
			if mx >= 0 {
				if b < 0 {
					mx = -1
				} else {
					mx += b
				}
			}
		}
		return total, mx, true
	case syntax.OpAlternate:
		mn, mx := -1, 0
		for _, s := range re.Sub {
			a, b, ok := lengths(s)
			if !ok {
				return 0, 0, false
			}
			if mn < 0 || a < mn {
				mn = a
			}
			if mx >= 0 && (b < 0 || b > mx) {
				mx = b
			}
		}
		return mn, mx, true
	case syntax.OpQuest:
		_, b, ok := lengths(re.Sub[0])
		return 0, b, ok
	case syntax.OpStar:
		_, _, ok := lengths(re.Sub[0])
		return 0, -1, ok
	case syntax.OpPlus:
		a, _, ok := lengths(re.Sub[0])
		return a, -1, ok
	case syntax.OpRepeat:
		a, b, ok := lengths(re.Sub[0])
		if !ok {
			return 0, 0, false
		}
		mx := -1
		if re.Max >= 0 && b >= 0 {
			mx = b * re.Max
		}
		return a * re.Min, mx, true
	}
	return 0, 0, false // any char, anchors, everything else
}

// requiredBytes returns a set every match must contain a byte of.
func requiredBytes(re *syntax.Regexp) ([256]bool, bool) {
	var set [256]bool
	switch re.Op {
	case syntax.OpLiteral:
		if len(re.Rune) == 0 || re.Rune[0] > 0x7f {
			return set, false
		}
		r := re.Rune[0]
		set[r] = true
		if re.Flags&syntax.FoldCase != 0 {
			if r >= 'a' && r <= 'z' {
				set[r-32] = true
			} else if r >= 'A' && r <= 'Z' {
				set[r+32] = true
			}
		}
		return set, true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1] > 0x7f {
				return set, false
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				set[r] = true
			}
		}
		return set, true
	case syntax.OpCapture, syntax.OpPlus:
		return requiredBytes(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredBytes(re.Sub[0])
		}
	case syntax.OpConcat:
		best, bestN, found := set, 257, false
		for _, s := range re.Sub {
			if c, ok := requiredBytes(s); ok {
				n := 0
				for _, b := range c {
					if b {
						n++
					}
				}
				if n < bestN {
					best, bestN, found = c, n, true
				}
			}
		}
		return best, found
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			c, ok := requiredBytes(s)
			if !ok {
				return set, false
			}
			for i, b := range c {
				set[i] = set[i] || b
			}
		}
		return set, true
	}
	return set, false
}

// windowedMinBytes: below this, windowing costs more than it saves.
const windowedMinBytes = 4096

// findWindowed runs re only over the parts of text a match could occupy:
// within maxLen bytes of a byte from need, each window widened by one byte
// either side so \b sees the same neighbours it would in the whole text. A
// match cannot start or end in that extra byte (it would hold no needed byte
// within reach), so the matches are exactly those of the whole text. When the
// windows would cover most of the text it just searches the whole of it.
func findWindowed(re *regexp.Regexp, w window, text string) [][]int {
	if w.prefix {
		return findPrefixed(re, w, text)
	}
	if w.runs {
		return findRuns(re, w, text)
	}
	n := len(text)
	var wins [][2]int
	covered := 0
	for i := 0; i < n; i++ {
		if !w.need[text[i]] {
			continue
		}
		s, e := i-w.maxLen+1, i+w.maxLen
		if s < 0 {
			s = 0
		}
		if e > n {
			e = n
		}
		if k := len(wins) - 1; k >= 0 && s <= wins[k][1] {
			covered += e - wins[k][1]
			wins[k][1] = e
		} else {
			wins = append(wins, [2]int{s, e})
			covered += e - s
		}
		if covered*10 > n*6 {
			if w.chunk {
				return findChunked(re, &w.split, text)
			}
			return re.FindAllStringIndex(text, -1)
		}
	}
	var out [][]int
	for _, win := range wins {
		s, e := win[0], win[1]
		if s > 0 {
			s--
		}
		if e < n {
			e++
		}
		for _, loc := range re.FindAllStringIndex(text[s:e], -1) {
			out = append(out, []int{loc[0] + s, loc[1] + s})
		}
	}
	return out
}

// runsWindow is the window for a regex whose length is unbounded (or not
// ASCII-only): the bytes a match may contain, when that set leaves out
// enough bytes to split text into runs.
func runsWindow(tree *syntax.Regexp, need [256]bool) window {
	allow, ok := allowedBytes(tree)
	if !ok || !canMatchNonEmptyOnly(tree) {
		return window{}
	}
	n := 0
	for i := range allow {
		if allow[i] {
			n++
		}
		if need[i] && !allow[i] {
			return window{} // cannot happen; refuse rather than guess
		}
	}
	if n > 240 {
		return window{}
	}
	w := window{ok: true, runs: true, need: need, allow: allow}
	w.split, w.chunk = splitBytes(allow)
	return w
}

// canMatchNonEmptyOnly reports that the regex never matches the empty string.
func canMatchNonEmptyOnly(tree *syntax.Regexp) bool {
	re, err := regexp.Compile(tree.String())
	return err == nil && !re.MatchString("")
}

// allowedBytes is every byte that can appear in a match. Any non-ASCII rune
// admits all bytes from 0x80 up. Anchors other than \b and \B are refused:
// their meaning depends on more than one neighbouring byte.
func allowedBytes(re *syntax.Regexp) ([256]bool, bool) {
	var set [256]bool
	high := func() {
		for b := 0x80; b <= 0xff; b++ {
			set[b] = true
		}
	}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return set, true
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if r > 0x7f {
				high()
				continue
			}
			set[r] = true
			if re.Flags&syntax.FoldCase != 0 {
				if r >= 'a' && r <= 'z' {
					set[r-32] = true
				} else if r >= 'A' && r <= 'Z' {
					set[r+32] = true
				}
				if r == 'k' || r == 'K' || r == 's' || r == 'S' {
					high() // Kelvin sign and long s fold to k and s
				}
			}
		}
		return set, true
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			lo, hi := re.Rune[i], re.Rune[i+1]
			if hi > 0x7f {
				high()
				hi = 0x7f
			}
			for r := lo; r <= hi; r++ {
				set[r] = true
			}
		}
		return set, true
	case syntax.OpAnyCharNotNL:
		for i := range set {
			set[i] = i != '\n'
		}
		return set, true
	case syntax.OpAnyChar:
		for i := range set {
			set[i] = true
		}
		return set, true
	case syntax.OpCapture, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat,
		syntax.OpConcat, syntax.OpAlternate:
		for _, sub := range re.Sub {
			c, ok := allowedBytes(sub)
			if !ok {
				return set, false
			}
			for i, b := range c {
				set[i] = set[i] || b
			}
		}
		return set, true
	}
	return set, false
}

// findRuns searches only the maximal runs of allowed bytes that hold a
// needed byte, each widened by one byte either side for \b. Those extra
// bytes are not allowed bytes, so no match can include them.
func findRuns(re *regexp.Regexp, w window, text string) [][]int {
	n := len(text)
	var wins [][2]int
	covered := 0
	for i := 0; i < n; {
		if !w.allow[text[i]] {
			i++
			continue
		}
		s, has := i, false
		for i < n && w.allow[text[i]] {
			if w.need[text[i]] {
				has = true
			}
			i++
		}
		if has {
			wins = append(wins, [2]int{s, i})
			covered += i - s
			if covered*10 > n*6 {
				if w.chunk {
					return findChunked(re, &w.split, text)
				}
				return re.FindAllStringIndex(text, -1)
			}
		}
	}
	var out [][]int
	for _, win := range wins {
		s, e := win[0], win[1]
		if s > 0 {
			s--
		}
		if e < n {
			e++
		}
		for _, loc := range re.FindAllStringIndex(text[s:e], -1) {
			out = append(out, []int{loc[0] + s, loc[1] + s})
		}
	}
	return out
}

// prefixWindow applies to a regex that is a concatenation beginning with an
// optional \b and then a literal or an alternation whose every branch begins
// with a literal of two or more letters: every match starts at an occurrence
// of one of those literals.
func prefixWindow(re *regexp.Regexp, tree *syntax.Regexp) (window, bool) {
	if tree.Op != syntax.OpConcat || len(tree.Sub) < 2 || !canMatchNonEmptyOnly(tree) {
		return window{}, false
	}
	subs := tree.Sub
	w := window{}
	if subs[0].Op == syntax.OpWordBoundary {
		w.wb = true
		subs = subs[1:]
	}
	first := subs[0]
	branches := []*syntax.Regexp{first}
	if first.Op == syntax.OpAlternate {
		branches = first.Sub
	}
	fold := -1
	for _, b := range branches {
		lit := leadingLiteral(b)
		if lit == nil || len(lit.Rune) < 2 {
			return window{}, false
		}
		f := 0
		if lit.Flags&syntax.FoldCase != 0 {
			f = 1
		}
		if fold >= 0 && f != fold {
			return window{}, false
		}
		fold = f
		var sb strings.Builder
		for _, r := range lit.Rune {
			if r > 0x7f {
				return window{}, false
			}
			if f == 1 && r >= 'A' && r <= 'Z' {
				r += 32
			}
			sb.WriteRune(r)
		}
		w.lits = append(w.lits, sb.String())
	}
	if w.wb {
		for _, l := range w.lits {
			if !isWordByte(l[0]) {
				return window{}, false
			}
		}
	}
	anchored, err := regexp.Compile(`^(?:` + re.String() + `)`)
	if err != nil {
		return window{}, false
	}
	w.ok, w.prefix, w.fold, w.anchored = true, true, fold == 1, anchored
	return w, true
}

func leadingLiteral(re *syntax.Regexp) *syntax.Regexp {
	for {
		switch re.Op {
		case syntax.OpLiteral:
			return re
		case syntax.OpCapture:
			re = re.Sub[0]
		case syntax.OpConcat:
			if len(re.Sub) == 0 {
				return nil
			}
			re = re.Sub[0]
		default:
			return nil
		}
	}
}

// asciiLower lowers A-Z only, so offsets are unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// findPrefixed tries the regex anchored at each occurrence of a starting
// literal, in order, skipping those inside an earlier match: the same starts,
// in the same order, a whole-text search would take.
func findPrefixed(re *regexp.Regexp, w window, text string) [][]int {
	hay := text
	if w.fold {
		// Go folds the long s and the Kelvin sign to s and k; an ASCII
		// search would miss those spellings, so such text is searched whole.
		if strings.Contains(text, "\u017f") || strings.Contains(text, "\u212a") {
			return re.FindAllStringIndex(text, -1)
		}
		hay = asciiLower(text)
	}
	var starts []int
	for _, l := range w.lits {
		for off := 0; ; {
			i := strings.Index(hay[off:], l)
			if i < 0 {
				break
			}
			starts = append(starts, off+i)
			off += i + 1
		}
	}
	if len(starts) == 0 {
		return nil
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	var out [][]int
	end := 0
	for _, p := range starts {
		if p < end {
			continue
		}
		if w.wb && p > 0 && isWordByte(text[p-1]) {
			continue
		}
		if loc := w.anchored.FindStringIndex(text[p:]); loc != nil {
			out = append(out, []int{p, p + loc[1]})
			end = p + loc[1]
		}
	}
	return out
}
