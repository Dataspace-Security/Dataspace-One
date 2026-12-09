// Package pac evaluates proxy auto-config (PAC) files: the
// FindProxyForURL(url, host) JavaScript function that a corporate network
// publishes so browsers and agents know which proxy to use for which address.
//
// # Why not a full JavaScript engine
//
// A PAC file is downloaded from the network and then run inside the agent,
// which runs as root / LocalSystem. A complete JavaScript engine (goja, otto,
// V8) would bring a large attack surface into that process for a job that
// needs very little of the language, and none of them is a dependency of this
// module today. Real PAC files are small programs over strings: if/else
// chains, a few local variables, the odd array of domains walked with a for
// loop, string methods like toLowerCase and indexOf, and the standard helper
// functions (dnsDomainIs, shExpMatch, isInNet, ...). This package implements
// exactly that subset as a tree-walking interpreter in pure Go.
//
// The sandbox is the language itself: there is no global object, no
// prototype chain, no eval, no regular expressions, no timers, no I/O beyond
// the DNS lookups the PAC standard defines (dnsResolve, isResolvable,
// isInNet), and those go through a resolver the caller supplies with a
// timeout. Every run is bounded by a step budget, a call depth and a string
// size limit, so a hostile or broken PAC (an endless loop, runaway
// recursion, a string doubled in a loop) fails with an error instead of
// hanging or exhausting the agent. A construct outside the subset is a
// compile error, and the caller then falls back to its non-PAC behaviour
// rather than guessing.
package pac

import (
	"fmt"
	"strconv"
	"strings"
)

type tokKind int

const (
	tEOF tokKind = iota
	tIdent
	tNum
	tStr
	tPunct
	tKeyword
)

type token struct {
	kind tokKind
	text string // identifier, keyword or punctuation; the decoded string for tStr
	num  float64
	line int
}

var keywords = map[string]bool{
	"function": true, "var": true, "let": true, "const": true, "if": true, "else": true,
	"return": true, "for": true, "while": true, "do": true, "break": true, "continue": true,
	"true": true, "false": true, "null": true, "undefined": true, "typeof": true,
}

// Longest first, so ">>=" is not read as ">" ">=".
var puncts = []string{
	"===", "!==", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=",
	"{", "}", "(", ")", "[", "]", ";", ",", "<", ">", "+", "-", "*", "/", "%", "!", "=", "?", ":", ".",
}

// MaxScriptSize bounds the PAC source accepted at all.
const MaxScriptSize = 1 << 20

func lex(src string) ([]token, error) {
	if len(src) > MaxScriptSize {
		return nil, fmt.Errorf("pac: script larger than %d bytes", MaxScriptSize)
	}
	var out []token
	line := 1
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case strings.HasPrefix(src[i:], "\xef\xbb\xbf"): // a byte order mark
			i += 3
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("pac: line %d: unterminated comment", line)
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 4
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && isIdentPart(src[j]) {
				j++
			}
			w := src[i:j]
			k := tIdent
			if keywords[w] {
				k = tKeyword
			}
			out = append(out, token{kind: k, text: w, line: line})
			i = j
		case c >= '0' && c <= '9' || (c == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9'):
			j := i
			for j < len(src) && (src[j] >= '0' && src[j] <= '9' || src[j] == '.') {
				j++
			}
			f, err := strconv.ParseFloat(src[i:j], 64)
			if err != nil {
				return nil, fmt.Errorf("pac: line %d: bad number %q", line, src[i:j])
			}
			out = append(out, token{kind: tNum, num: f, text: src[i:j], line: line})
			i = j
		case c == '"' || c == '\'':
			s, n, err := lexString(src[i:], line)
			if err != nil {
				return nil, err
			}
			out = append(out, token{kind: tStr, text: s, line: line})
			i += n
		default:
			matched := false
			for _, p := range puncts {
				if strings.HasPrefix(src[i:], p) {
					out = append(out, token{kind: tPunct, text: p, line: line})
					i += len(p)
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("pac: line %d: unexpected character %q", line, c)
			}
		}
	}
	return append(out, token{kind: tEOF, line: line}), nil
}

func lexString(s string, line int) (string, int, error) {
	q := s[0]
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == q:
			return b.String(), i + 1, nil
		case c == '\n':
			return "", 0, fmt.Errorf("pac: line %d: unterminated string", line)
		case c == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '0':
				b.WriteByte(0)
			case '\n':
				// A line continuation.
			default:
				b.WriteByte(s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, fmt.Errorf("pac: line %d: unterminated string", line)
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }
