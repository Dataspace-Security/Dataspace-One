package corpus_test

import (
	"crypto/rand"
	"fmt"
	"strings"
	"testing"

	"github.com/dataspace-security/dlp/internal/detection"
	"github.com/dataspace-security/dlp/internal/detection/corpus"
	"github.com/dataspace-security/dlp/internal/edm"
)

// TestExactMatchingBeatsPatternsOnTheResidual measures the claim the roadmap
// makes for this feature: that it is the biggest precision win available.
//
// The corpus records two irreducible false-positive sources -- Verhoeff accepts
// one twelve-digit string in ten, and a ten-digit number beginning 6-9 is both a
// mobile and an air waybill. Neither is fixable by a better pattern. This builds
// an index over the same customers the positive documents describe and checks
// that exact matching finds them while leaving every ordinary file alone.
func TestExactMatchingBeatsPatternsOnTheResidual(t *testing.T) {
	c := corpus.Build()

	// Index the records that actually appear in the corpus's customer export,
	// which is what a tenant uploading their CRM would produce.
	var export *corpus.Document
	for i := range c.Documents {
		if c.Documents[i].Name == "customer-export.csv" {
			export = &c.Documents[i]
		}
	}
	if export == nil {
		t.Fatal("the corpus no longer contains customer-export.csv")
	}

	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}

	rows := strings.Split(strings.TrimSpace(export.Text), "\n")
	header := strings.Split(rows[0], ",")
	b, err := edm.NewBuilder("customers", header, len(rows), salt)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows[1:] {
		b.AddRow(strings.Split(row, ","))
	}
	index := b.Build()

	// The document the index was built from is found, by definition.
	if got := index.Scan(export.Text, edm.DefaultMatchOptions()); !got.Matched {
		t.Fatalf("the indexed export did not match itself: %+v", got)
	}

	// And nothing else in the corpus does -- including the two documents whose
	// pattern-detector false positives the corpus records as irreducible.
	var alerted []string
	for _, doc := range c.Documents {
		if doc.Name == "customer-export.csv" {
			continue
		}
		if got := index.Scan(doc.Text, edm.DefaultMatchOptions()); got.Matched {
			alerted = append(alerted, fmt.Sprintf("%s (%d records)", doc.Name, got.Records))
		}
	}
	if len(alerted) > 0 {
		t.Errorf("exact matching alerted on %d document(s) that are not the tenant's data: %s",
			len(alerted), strings.Join(alerted, ", "))
	}
}

// TestExactMatchingFindsWhatPatternsCannot is the other half of the case for
// the feature, and the more commercially interesting one.
//
// No pattern describes a customer's name, their internal account number, or
// their policy reference. A leak of those is invisible to every detector in the
// engine and is exactly what a bank's own DLP requirement asks about.
func TestExactMatchingFindsWhatPatternsCannot(t *testing.T) {
	salt := make([]byte, edm.SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}

	b, err := edm.NewBuilder("customers", []string{"name", "cif", "branch"}, 100, salt)
	if err != nil {
		t.Fatal(err)
	}
	b.AddRow([]string{"Meera Krishnan", "CIF88213307", "Andheri East"})
	index := b.Build()

	// A leak with no regulated identifier anywhere in it.
	leak := "Escalation: Meera Krishnan, CIF88213307, disputed charge on the Andheri East account.\n"

	if got := detection.Default().Scan(leak, detection.DefaultOptions()); got.Label.Rank > detection.Internal.Rank {
		t.Fatalf("the pattern engine classified this %s, so it does not demonstrate the gap",
			got.Label.Name)
	}
	if got := index.Scan(leak, edm.DefaultMatchOptions()); !got.Matched {
		t.Errorf("exact matching missed a customer record that no pattern describes: %+v", got)
	}
}
