package detection

import (
	"strings"
	"testing"
)

func TestPHIRelationshipDetector(t *testing.T) {
	d := PHIRelationshipDetector{}

	phiText := "Patient Name: Rahul Sharma\nMRN-928374\nDiagnosis: Type 2 Diabetes\nDr. Verma"
	matches := d.Find(phiText)
	if len(matches) != 1 {
		t.Fatalf("expected 1 PHI cluster match, got %d", len(matches))
	}
	if matches[0].Confidence < 0.90 {
		t.Fatalf("expected >=0.90 confidence for 3-class PHI cluster, got %.2f", matches[0].Confidence)
	}
	if strings.Contains(matches[0].Redacted, "Rahul") || strings.Contains(matches[0].Redacted, "928374") {
		t.Fatalf("redacted summary leaked raw PHI: %q", matches[0].Redacted)
	}

	benign := "Quarterly engineering roadmap and release notes for Q4."
	if got := d.Find(benign); len(got) != 0 {
		t.Fatalf("expected 0 matches on benign text, got %d", len(got))
	}
}

func TestWinnowSimilarity(t *testing.T) {
	docA := WinnowFingerprint("Confidential Project Orion architecture and key rotation schedule for 2026.", 16)
	docB := WinnowFingerprint("Confidential Project Orion architecture and key rotation schedule for 2027!", 16)
	docC := WinnowFingerprint("Completely unrelated grocery shopping list with apples and bread.", 16)

	simAB := JaccardSimilarity(docA, docB)
	simAC := JaccardSimilarity(docA, docC)
	if simAB <= 0.5 {
		t.Fatalf("expected high similarity for near-duplicate doc, got %.2f", simAB)
	}
	if simAC >= 0.1 {
		t.Fatalf("expected near-zero similarity for unrelated doc, got %.2f", simAC)
	}
}
