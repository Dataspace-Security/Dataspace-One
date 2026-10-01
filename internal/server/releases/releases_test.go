package releases

import (
	"strings"
	"testing"
)

func TestTheEmbeddedNotesParseAndAreNewestFirst(t *testing.T) {
	entries, err := Embedded()
	if err != nil {
		t.Fatalf("docs/RELEASES.md does not parse: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
	if Latest() != entries[0].Version {
		t.Errorf("Latest() = %q, want the first entry's %q", Latest(), entries[0].Version)
	}
	// Dates never increase down the file: the panel renders in file order and
	// labels the top "newest".
	for i := 1; i < len(entries); i++ {
		if entries[i].Date > entries[i-1].Date {
			t.Errorf("entry %d (%s) is dated after entry %d (%s)", i, entries[i].Date, i-1, entries[i-1].Date)
		}
	}
	for _, e := range entries {
		if e.Title == "" || e.Body == "" {
			t.Errorf("%s %q: empty title or body", e.Version, e.Title)
		}
		if e.Link != nil && !strings.HasPrefix(e.Link.Path, "/") {
			t.Errorf("%s %q: link path %q is not console-relative", e.Version, e.Title, e.Link.Path)
		}
	}
}

func TestParseReadsTheDocumentedShape(t *testing.T) {
	src := `# Notes

Preamble that is ignored.

## 2026.10.1 — 2026-10-01

### [feature] Grouped sidebar
Line one.
Line two.
Link: /incidents | Try it on Incidents

### [security] Keys expire
Body.

## 2026.9.4 - 2026-09-28

### [deprecation] Old thing retires
Migrate.
`
	entries, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(entries))
	}
	first := entries[0]
	if first.Version != "2026.10.1" || first.Date != "2026-10-01" || first.Kind != Feature || first.Title != "Grouped sidebar" {
		t.Errorf("first = %+v", first)
	}
	if first.Body != "Line one. Line two." {
		t.Errorf("body = %q, want the lines joined", first.Body)
	}
	if first.Link == nil || first.Link.Path != "/incidents" || first.Link.Label != "Try it on Incidents" {
		t.Errorf("link = %+v", first.Link)
	}
	if entries[1].Link != nil {
		t.Errorf("second entry has a link it never declared: %+v", entries[1].Link)
	}
	if entries[2].Version != "2026.9.4" || entries[2].Kind != Deprecation {
		t.Errorf("third = %+v", entries[2])
	}
}

func TestParseRefusesWhatThePanelCouldNotShow(t *testing.T) {
	for name, src := range map[string]string{
		"unknown kind":        "## 1 — 2026-01-01\n\n### [improvement] x\nbody\n",
		"entry before header": "### [fix] x\nbody\n",
		"bad release heading": "## 1\n\n### [fix] x\nbody\n",
		"bad link":            "## 1 — 2026-01-01\n\n### [fix] x\nbody\nLink: incidents\n",
	} {
		if _, err := Parse(src); err == nil {
			t.Errorf("%s: parsed without error", name)
		}
	}
}
