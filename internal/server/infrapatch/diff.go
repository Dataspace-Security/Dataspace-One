package infrapatch

import (
	"regexp"
	"strings"
)

// ConfigDiff is what changed between two configurations: lines removed
// ("-") and added ("+"), secret-looking values masked.
type ConfigDiff struct {
	Added   int      `json:"added"`
	Removed int      `json:"removed"`
	Lines   []string `json:"lines"`
	// Truncated: more lines changed than MaxDiffLines.
	Truncated bool `json:"truncated"`
}

// MaxDiffLines bounds a diff kept with a change or shown in the console.
const MaxDiffLines = 2000

// secretLineRe finds a keyword that introduces a secret; everything after
// it on the line is masked.
var secretLineRe = regexp.MustCompile(`(?i)(password|passwd|secret|psk|pre-shared|private-key|community|token|key\s+\d|enc\s|ENC\s|hash)`)

// maskSecret keeps a line up to the keyword that introduces a secret.
func maskSecret(line string) string {
	loc := secretLineRe.FindStringIndex(line)
	if loc == nil {
		return line
	}
	return line[:loc[1]] + " <masked>"
}

// diffLimit is the size above which the diff is set-based (which lines are
// only in one side) rather than an ordered LCS; configurations that large
// are rare and the LCS table would not fit.
const diffLimit = 4000

// DiffConfigs compares two configurations line by line. Timestamps a
// vendor writes into every export (FortiOS "#conf_file_ver", "!Time:" or
// "! Last configuration change" on Cisco) are not changes and are skipped.
func DiffConfigs(before, after []byte) ConfigDiff {
	a, b := configLines(before), configLines(after)
	var d ConfigDiff
	emit := func(prefix, line string) {
		if prefix == "+" {
			d.Added++
		} else {
			d.Removed++
		}
		if len(d.Lines) < MaxDiffLines {
			d.Lines = append(d.Lines, prefix+" "+maskSecret(line))
		} else {
			d.Truncated = true
		}
	}
	if len(a) > diffLimit || len(b) > diffLimit {
		count := map[string]int{}
		for _, l := range a {
			count[l]++
		}
		for _, l := range b {
			count[l]--
		}
		for _, l := range a {
			if count[l] > 0 {
				emit("-", l)
				count[l]--
			}
		}
		for _, l := range b {
			if count[l] < 0 {
				emit("+", l)
				count[l]++
			}
		}
		return d
	}
	// Longest common subsequence, then walk it.
	n, m := len(a), len(b)
	lcs := make([][]int32, n+1)
	for i := range lcs {
		lcs[i] = make([]int32, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			emit("-", a[i])
			i++
		default:
			emit("+", b[j])
			j++
		}
	}
	for ; i < n; i++ {
		emit("-", a[i])
	}
	for ; j < m; j++ {
		emit("+", b[j])
	}
	return d
}

var volatileLineRe = regexp.MustCompile(`(?i)^(#conf_file_ver|#buildno|!\s*time:|!\s*last configuration change|!\s*nvram config last updated|building configuration)`)

func configLines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		l = strings.TrimRight(l, " \t")
		if l == "" || volatileLineRe.MatchString(strings.TrimSpace(l)) {
			continue
		}
		out = append(out, l)
	}
	return out
}
