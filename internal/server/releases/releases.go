// Package releases parses docs/RELEASES.md into what the console's "What
// changed" panel renders.
//
// The notes are a file embedded in the binary rather than rows in the
// database: they describe this build, so they must ship with it, and a
// deployment restored from last month's backup must not show last month's
// notes against this month's code. The database holds only how far each
// person has read (users.last_seen_release).
package releases

import (
	"bufio"
	"fmt"
	"strings"
	"sync"

	"github.com/dataspace-security/dssone/docs"
)

// Kind is what an entry changes. The vocabulary is closed because the panel
// filters on it: a kind the filter does not know about is one nobody can
// find.
type Kind string

const (
	Feature     Kind = "feature"
	Fix         Kind = "fix"
	Security    Kind = "security"
	Deprecation Kind = "deprecation"
)

// Entry is one line of a release.
type Entry struct {
	Version string `json:"version"`
	Date    string `json:"date"` // YYYY-MM-DD
	Kind    Kind   `json:"kind"`
	Title   string `json:"title"`
	Body    string `json:"body"`
	// Link points at the console page to try it on; nil when there is none.
	Link *Link `json:"link,omitempty"`
	// Channel is "stable", or "beta" for an entry marked `[beta]` after its
	// kind: a change only a workspace on the beta channel has (PRD 31).
	Channel string `json:"channel"`
}

// Release channels (PRD 31). Stable is everyone; beta is the workspaces an
// operator has let opt in (flags.BetaReleaseChannel), and sees both.
const (
	ChannelStable = "stable"
	ChannelBeta   = "beta"
)

// ValidChannel reports whether c is a channel.
func ValidChannel(c string) bool { return c == ChannelStable || c == ChannelBeta }

// ForChannel keeps the entries a workspace on channel c should see: beta
// sees everything, stable sees only stable entries.
func ForChannel(entries []Entry, c string) []Entry {
	if c == ChannelBeta {
		return entries
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.Channel != ChannelBeta {
			out = append(out, e)
		}
	}
	return out
}

// Link is a console path and the words on it.
type Link struct {
	Path  string `json:"path"`
	Label string `json:"label"`
}

var (
	parseOnce sync.Once
	parsed    []Entry
	parseErr  error
)

// Embedded returns the entries in docs/RELEASES.md, newest first, parsed once.
func Embedded() ([]Entry, error) {
	parseOnce.Do(func() { parsed, parseErr = Parse(docs.ReleasesMD) })
	return parsed, parseErr
}

// Latest is the newest version in the embedded notes, or "" when there are
// none: what the sidebar's version link prints.
func Latest() string {
	entries, err := Embedded()
	if err != nil || len(entries) == 0 {
		return ""
	}
	return entries[0].Version
}

// Parse reads the format docs/RELEASES.md documents at its top. Entries come
// back in file order, which the file keeps newest first. Anything before the
// first `## ` heading is preamble and ignored.
//
// Strict about the two headings and lenient about everything else: a typo in
// a kind is an error, because the panel would silently hide the entry; a
// stray blank line is not.
func Parse(src string) ([]Entry, error) {
	var (
		entries []Entry
		cur     *Entry
		version string
		date    string
		body    []string
		lineNo  int
	)
	flush := func() {
		if cur == nil {
			return
		}
		cur.Body = strings.Join(body, " ")
		entries = append(entries, *cur)
		cur, body = nil, nil
	}

	sc := bufio.NewScanner(strings.NewReader(src))
	for sc.Scan() {
		lineNo++
		line := strings.TrimRight(sc.Text(), " \t")
		switch {
		case strings.HasPrefix(line, "## "):
			flush()
			v, d, ok := strings.Cut(strings.TrimSpace(line[3:]), " — ")
			if !ok {
				v, d, ok = strings.Cut(strings.TrimSpace(line[3:]), " - ")
			}
			if !ok || strings.TrimSpace(v) == "" || len(strings.TrimSpace(d)) != len("2006-01-02") {
				return nil, fmt.Errorf("releases: line %d: want `## <version> — <YYYY-MM-DD>`, got %q", lineNo, line)
			}
			version, date = strings.TrimSpace(v), strings.TrimSpace(d)
		case strings.HasPrefix(line, "### "):
			flush()
			if version == "" {
				return nil, fmt.Errorf("releases: line %d: entry before any release heading", lineNo)
			}
			rest := strings.TrimSpace(line[4:])
			if !strings.HasPrefix(rest, "[") {
				return nil, fmt.Errorf("releases: line %d: want `### [<kind>] <title>`, got %q", lineNo, line)
			}
			kind, title, ok := strings.Cut(rest[1:], "]")
			if !ok || strings.TrimSpace(title) == "" {
				return nil, fmt.Errorf("releases: line %d: want `### [<kind>] <title>`, got %q", lineNo, line)
			}
			k := Kind(strings.TrimSpace(kind))
			switch k {
			case Feature, Fix, Security, Deprecation:
			default:
				return nil, fmt.Errorf("releases: line %d: unknown kind %q", lineNo, kind)
			}
			title = strings.TrimSpace(title)
			channel := ChannelStable
			if rest, ok := strings.CutPrefix(title, "[beta]"); ok {
				channel, title = ChannelBeta, strings.TrimSpace(rest)
				if title == "" {
					return nil, fmt.Errorf("releases: line %d: a [beta] entry needs a title", lineNo)
				}
			}
			cur = &Entry{Version: version, Date: date, Kind: k, Title: title, Channel: channel}
		case cur != nil && strings.HasPrefix(line, "Link:"):
			path, label, ok := strings.Cut(strings.TrimSpace(line[len("Link:"):]), "|")
			path, label = strings.TrimSpace(path), strings.TrimSpace(label)
			if !ok || !strings.HasPrefix(path, "/") || label == "" {
				return nil, fmt.Errorf("releases: line %d: want `Link: /path | label`, got %q", lineNo, line)
			}
			cur.Link = &Link{Path: path, Label: label}
		case cur != nil && strings.TrimSpace(line) != "":
			body = append(body, strings.TrimSpace(line))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("releases: %w", err)
	}
	flush()
	return entries, nil
}
