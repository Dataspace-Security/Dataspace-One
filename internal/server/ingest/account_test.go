package ingest

import "testing"

// TestDestinationAccountKeepsOnlyTheTwoWords: the account classification is
// context for an analyst (GA15). The two words policy.ClassifyAccount
// produces are kept, case-folded; anything else is unknown, never an error
// that would cost the event.
func TestDestinationAccountKeepsOnlyTheTwoWords(t *testing.T) {
	for in, want := range map[string]string{
		"personal": "personal", "Corporate": "corporate", " personal ": "personal",
		"": "", "business": "", "personal;drop": "",
	} {
		if got := destinationAccount(in); got != want {
			t.Errorf("destinationAccount(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTrueTypeKeepsOnlyTheAgentsVocabulary: the type a file's bytes show
// (PRD 37) is a word from a closed list; anything else is dropped rather
// than stored, so the column never carries free text an endpoint chose.
func TestTrueTypeKeepsOnlyTheAgentsVocabulary(t *testing.T) {
	for in, want := range map[string]string{
		"xlsx": "xlsx", "EXE": "exe", " pdf ": "pdf",
		"": "", "spreadsheet": "", "xlsx; drop table": "",
	} {
		if got := trueType(in); got != want {
			t.Errorf("trueType(%q) = %q, want %q", in, got, want)
		}
	}
}
