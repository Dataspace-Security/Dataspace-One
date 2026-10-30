package corpus_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/detection/corpus"
)

// TestSyntheticIdentifiersAreValid is the corpus's own integrity check.
//
// A corpus of invalid identifiers would measure the regexes and nothing else,
// and it would fail silently: recall would simply read low and look like a
// detector problem. Every generated value has to satisfy the same validator the
// detector applies.
func TestSyntheticIdentifiersAreValid(t *testing.T) {
	c := corpus.Build()
	reg := detection.Default()

	for _, doc := range c.Documents {
		if doc.Kind != corpus.Positive {
			continue
		}
		for id, want := range doc.WantCounts {
			if want == 0 {
				continue
			}
			d, ok := reg.Get(id)
			if !ok {
				t.Errorf("%s expects detector %q, which does not exist", doc.Name, id)
				continue
			}
			// Find, not Scan: this checks the candidate pattern and the
			// validator, before any context scoring can mask a bad value.
			if got := len(d.Find(doc.Text)); got < want {
				t.Errorf("%s: detector %q finds %d raw candidates but the document claims %d — "+
					"the generated identifiers are probably not valid",
					doc.Name, id, got, want)
			}
		}
	}
}

// TestCorpusIsDeterministic. A corpus that changes between runs cannot be a
// regression gate: a precision drop would be indistinguishable from a different
// roll of the dice.
func TestCorpusIsDeterministic(t *testing.T) {
	a, b := corpus.Build(), corpus.Build()

	if len(a.Documents) != len(b.Documents) {
		t.Fatalf("two builds produced %d and %d documents", len(a.Documents), len(b.Documents))
	}
	for i := range a.Documents {
		if a.Documents[i].Text != b.Documents[i].Text {
			t.Fatalf("document %q differs between builds", a.Documents[i].Name)
		}
	}
}

// TestDocumentNamesAreUnique so a failure report names one document.
func TestDocumentNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, doc := range corpus.Build().Documents {
		if seen[doc.Name] {
			t.Errorf("duplicate document name %q", doc.Name)
		}
		seen[doc.Name] = true
		if doc.Note == "" {
			t.Errorf("%s has no note; a fixture nobody can explain is a fixture nobody will maintain", doc.Name)
		}
	}
}

// TestNegativeDocumentsAreNotSensitive. A negative may legitimately contain a
// detectable thing -- a note naming three colleagues contains three addresses --
// but it must never be labelled as though the document itself were sensitive.
// Expecting a label above INTERNAL here would quietly turn a false alarm into a
// passing result.
func TestNegativeDocumentsAreNotSensitive(t *testing.T) {
	for _, doc := range corpus.Build().Documents {
		if doc.Kind != corpus.Negative {
			continue
		}
		if doc.WantLabel.Rank > detection.Internal.Rank {
			t.Errorf("negative document %s expects label %s; a negative that is allowed to be sensitive is not a negative",
				doc.Name, doc.WantLabel.Name)
		}
	}
}
