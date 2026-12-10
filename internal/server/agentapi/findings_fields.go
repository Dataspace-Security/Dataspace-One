package agentapi

import (
	"strings"
	"unicode"
)

// boundedOwner keeps an agent-reported file owner to 256 characters of
// printable text.
func boundedOwner(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 256 {
		s = string(r[:256])
	}
	return s
}

// validDigest is a lower-case hex SHA-256, or "".
func validDigest(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return ""
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ""
		}
	}
	return s
}
