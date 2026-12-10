package threatmodel

import (
	"regexp"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestForCustomersDropsCitationsAndKeepsMeaning(t *testing.T) {
	tables := map[string]bool{"label_history": true}
	for _, tc := range []struct{ in, want string }{
		{"Spool is sealed (`agent/quarantine/vault.go`, entry id as AAD); tamper protection (`docs/TAMPER_PROTECTION.md`)",
			"Spool is sealed (entry id as AAD); tamper protection"},
		{"Monitoring-scope exclusions (PRD 38): folders", "Monitoring-scope exclusions: folders"},
		{"Policy context spoofed (PRD 3.2: time, network)", "Policy context spoofed (time, network)"},
		{"Discovery remediation (PRD 39, 0550)", "Discovery remediation"},
		{"`ApproveDeployment` refuses it with `ErrHashBinding`", "Approve deployment refuses it with hash binding error"},
		{"`config.MigrateDataDirs` moves only when empty", "Config migrate data dirs moves only when empty"},
		{"kept in an append-only `label_history`", "kept in an append-only label history"},
		{"Migration 0460 adds the columns; also a CHECK in 0530", "A migration adds the columns; also a CHECK in the database schema"},
		{"needs `incident.triage` and `may_view_evidence`", "needs `incident.triage` and `may_view_evidence`"},
		{"asserted by `store/isolation_test.go`", "asserted by isolation test"},
		{"the `threat-model` job in `security.yml`", "the `threat-model` job in security pipeline"},
	} {
		if got := (cleaner{tables: tables}).text(tc.in); got != tc.want {
			t.Errorf("%q\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

var leaks = []*regexp.Regexp{
	regexp.MustCompile(`\.(go|sql|ya?ml|tsx?)\b`),
	regexp.MustCompile(`\bPRDs?\b`),
	regexp.MustCompile(`\bADRs?\b`),
	regexp.MustCompile(`\b0\d{3}\b`),
	regexp.MustCompile(`\b(internal|agent|server)/`),
}

// The shipped document, as customers see it, names no source file,
// migration, PRD or table, and keeps every row.
func TestTheCustomerThreatModelNamesNoCode(t *testing.T) {
	names := store.SchemaNames()
	if !names["device_groups"] || !names["policy_versions"] {
		t.Fatal("SchemaNames misses known tables")
	}
	in, out := Current(), ForCustomers(Current(), names)
	if len(in.Blocks) != len(out.Blocks) {
		t.Fatalf("%d blocks became %d", len(in.Blocks), len(out.Blocks))
	}
	if strings.Contains(out.Title, "PRD") || !strings.Contains(out.Title, "threat model") {
		t.Errorf("title %q", out.Title)
	}
	check := func(where, s string) {
		for _, re := range leaks {
			if m := re.FindString(s); m != "" {
				t.Errorf("%s still says %q: %s", where, m, s)
			}
		}
		for _, span := range codeSpan.FindAllStringSubmatch(s, -1) {
			if names[span[1]] || goExported.MatchString(span[1]) || goQualified.MatchString(span[1]) {
				t.Errorf("%s still cites %q", where, span[1])
			}
		}
		if strings.Contains(s, "()") || strings.Contains(s, "  ") {
			t.Errorf("%s is left untidy: %q", where, s)
		}
	}
	for i, b := range out.Blocks {
		switch b.Kind {
		case "heading", "paragraph":
			check(b.Kind, b.Text)
		case "list":
			for _, it := range b.Items {
				check("list item", it)
			}
		case "table":
			if len(b.Rows) != len(in.Blocks[i].Rows) {
				t.Errorf("table %v lost rows", b.Header)
			}
			for _, r := range b.Rows {
				for _, cell := range r {
					check("cell", cell)
				}
				if r[0] == "" {
					t.Errorf("a row lost its threat: %v", r)
				}
			}
		}
	}
	// The internal document is unchanged.
	if !strings.Contains(Current().Title, "PRD") {
		t.Error("the engineers' document lost its citations")
	}
}
