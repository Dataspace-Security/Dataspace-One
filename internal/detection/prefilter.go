package detection

import (
	"regexp"
	"regexp/syntax"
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
}

func windowOf(re *regexp.Regexp) window {
	tree, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return window{}
	}
	tree = tree.Simplify()
	minLen, maxLen, ascii := lengths(tree)
	if !ascii || minLen < 1 || maxLen < 1 || maxLen > 512 {
		return window{}
	}
	need, ok := requiredBytes(tree)
	if !ok {
		return window{}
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
	return window{ok: true, need: need, maxLen: maxLen}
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
