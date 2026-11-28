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
