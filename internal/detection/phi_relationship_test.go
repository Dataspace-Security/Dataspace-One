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

// The word gate in front of the patterns must never turn away a text they
// would match: the result is the same with and without it.
func TestPHIGateNeverHidesAMatch(t *testing.T) {
	texts := []string{
		"MRN: 123456 diagnosis of diabetes, patient name A Sharma",
		"UHID 99887766 and a Prescription for hypertension",
		"patient id ABCD1234 lab report attached, dob 1990",
		"PATIENT ID: ZX-9981 pathology findings, attending physician dr. Rao",
		"MRN 5544332 preſcription renewed",
		"Mrn-77665544 and Diabetes follow-up",
		"nothing medical here, only a quarterly sales table",
		"labour report for the plant",
		"",
	}
	d := PHIRelationshipDetector{}
	for _, text := range texts {
		gated := d.Find(text)
		ungated := d.find(text)
		if len(gated) != len(ungated) {
			t.Errorf("gate changed the result for %q: gated %d, ungated %d", text, len(gated), len(ungated))
		}
		if !phiMayMatch(text) && len(ungated) != 0 {
			t.Errorf("gate refused a text the patterns match: %q", text)
		}
	}
}
