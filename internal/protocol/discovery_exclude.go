package protocol

import (
	"path/filepath"
	"strings"
)

// MaxDiscoveryExclusions is how many directories one workspace may skip.
const MaxDiscoveryExclusions = 40

// DiscoveryExclusionOK reports whether a pattern may be stored. A directory
// name skips that name anywhere. A path skips that path and what is under
// it. A pattern that would skip a whole disk is refused.
func DiscoveryExclusionOK(p string) (string, bool) {
	p = strings.TrimSpace(p)
	if p == "" || len(p) > 200 || strings.ContainsAny(p, "\r\n\x00*") {
		return "", false
	}
	if strings.ContainsAny(p, `/\`) {
		c := filepath.Clean(p)
		if c == "." || strings.Trim(c, `/\`) == "" {
			return "", false
		}
		if vol := filepath.VolumeName(c); vol != "" && len(c) == len(vol)+1 {
			return "", false
		}
		return c, true
	}
	if p == "." || p == ".." || len(p) < 2 {
		return "", false
	}
	return p, true
}

// DiscoveryExcluded reports whether path, whose last element is name, is
// covered by one of the rules.
func DiscoveryExcluded(path, name string, rules []string) bool {
	clean := filepath.Clean(path)
	for _, raw := range rules {
		rule, ok := DiscoveryExclusionOK(raw)
		if !ok {
			continue
		}
		if !strings.ContainsAny(rule, `/\`) {
			if strings.EqualFold(name, rule) {
				return true
			}
			continue
		}
		if strings.EqualFold(clean, rule) {
			return true
		}
		sep := string(filepath.Separator)
		if strings.HasPrefix(strings.ToLower(clean), strings.ToLower(rule)+sep) {
			return true
		}
	}
	return false
}
