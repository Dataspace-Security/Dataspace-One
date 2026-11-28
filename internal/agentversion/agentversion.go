// Package agentversion orders agent release names and names the file each
// platform runs. The control plane and the agent both use it, so the server's
// "is this a downgrade" and the agent's "will I take this" cannot disagree.
package agentversion

import (
	"strconv"
	"strings"
)

// Compare orders two agent versions. It returns -1, 0 or 1 when a is older,
// the same as, or newer than b, and ok false when the two cannot be ordered.
//
// The rules are semver's where semver means something for how this project
// names builds, and stop short of it where it does not:
//
//   - A leading "v" and any "+build" suffix are ignored.
//   - Different major.minor.patch cores are ordered numerically.
//   - With the same core, a release is newer than any pre-release.
//   - Two different pre-releases of the same core cannot be ordered. The
//     control plane's own builds are named 0.0.0-<commit>, and ordering two
//     commit hashes alphabetically, as semver would, is a coin toss that
//     would let a fleet "upgrade" to an older build.
//   - A name that is not semver at all can only be equal to itself.
func Compare(a, b string) (int, bool) {
	if a == b {
		return 0, true
	}
	va, okA := parse(a)
	vb, okB := parse(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range va.core {
		switch {
		case va.core[i] < vb.core[i]:
			return -1, true
		case va.core[i] > vb.core[i]:
			return 1, true
		}
	}
	switch {
	case va.pre == vb.pre:
		return 0, true
	case va.pre == "":
		return 1, true
	case vb.pre == "":
		return -1, true
	}
	return 0, false
}

// Older reports whether a is known to be older than b. Two versions whose
// order is unknown are not older.
func Older(a, b string) bool {
	c, ok := Compare(a, b)
	return ok && c < 0
}

type version struct {
	core [3]uint64
	pre  string
}

func parse(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var v version
	if i := strings.IndexByte(s, '-'); i >= 0 {
		s, v.pre = s[:i], s[i+1:]
		if v.pre == "" {
			return version{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return version{}, false
	}
	for i, p := range parts {
		if p == "" {
			return version{}, false
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return version{}, false
		}
		v.core[i] = n
	}
	return v, true
}

// FileName is the release file an agent for goos/goarch runs, as
// scripts/build-release.sh and the deploy workflow name it.
func FileName(goos, goarch string) string {
	name := "dssone-agent-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// ValidName reports whether s is safe to use as a version: it is printed in
// the console, put in a URL path and compared with what a binary prints.
func ValidName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r == '.' || r == '-' || r == '+' || r == '_'):
		default:
			return false
		}
	}
	return true
}
