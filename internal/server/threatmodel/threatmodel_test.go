package threatmodel

import (
	"strings"
	"testing"
)

func TestParseTheSubset(t *testing.T) {
	d := Parse("# Title\n\nIntro line one\nline two.\n\n## STRIDE per component\n\n| Threat | Mitigation |\n|---|---|\n| Spoofing | `a|b` signed |\n| Short |\n\n- one\n  continued\n- two\n\n```\n box\n```\n")
	if d.Title != "Title" {
		t.Fatalf("title %q", d.Title)
	}
	want := []string{"paragraph", "heading", "table", "list", "code"}
	if len(d.Blocks) != len(want) {
		t.Fatalf("blocks %+v", d.Blocks)
	}
	for i, k := range want {
		if d.Blocks[i].Kind != k {
			t.Fatalf("block %d is %s, want %s", i, d.Blocks[i].Kind, k)
		}
	}
	if d.Blocks[0].Text != "Intro line one line two." {
		t.Errorf("paragraph %q", d.Blocks[0].Text)
	}
	if d.Blocks[1].ID != "stride-per-component" {
		t.Errorf("id %q", d.Blocks[1].ID)
	}
	tb := d.Blocks[2]
	if len(tb.Rows) != 2 || tb.Rows[0][1] != "`a|b` signed" || len(tb.Rows[1]) != 2 {
		t.Errorf("table %+v", tb)
	}
	if l := d.Blocks[3].Items; len(l) != 2 || l[0] != "one continued" {
		t.Errorf("list %q", l)
	}
	if d.Blocks[4].Text != " box" {
		t.Errorf("code %q", d.Blocks[4].Text)
	}
}

// The shipped document parses into the sections the page is built around.
func TestTheShippedThreatModelParses(t *testing.T) {
	d := Current()
	if !strings.Contains(d.Title, "threat model") {
		t.Fatalf("title %q", d.Title)
	}
	headings := map[string]bool{}
	tables := 0
	for _, b := range d.Blocks {
		if b.Kind == "heading" {
			headings[b.Text] = true
		}
		if b.Kind == "table" {
			tables++
			for _, r := range b.Rows {
				if len(r) != len(b.Header) {
					t.Fatalf("ragged row in a table under %v", b.Header)
				}
			}
		}
	}
	for _, h := range []string{"System and trust boundaries", "STRIDE per component", "Secure development lifecycle", "When to review"} {
		if !headings[h] {
			t.Errorf("no heading %q", h)
		}
	}
	if tables < 8 {
		t.Errorf("%d tables", tables)
	}
}
