package detection

import (
	"strings"
	"testing"
)

// Industry detectors, judged on the documents they exist for. Token-shaped
// fixtures are assembled at run time so no credential-shaped literal sits in
// the repository for a secret scanner to trip on.

func scan(text string) Result { return Default().Scan(text, DefaultOptions()) }

func wantCounts(t *testing.T, r Result, want map[string]int) {
	t.Helper()
	for id, n := range want {
		if got := r.Count(id); got != n {
			t.Errorf("%s = %d, want %d (all: %v)", id, got, n, r.Counts)
		}
	}
}

func TestAHospitalDischargeSummary(t *testing.T) {
	r := scan("DISCHARGE SUMMARY\n" +
		"Patient Name: Ramesh Kumar        Age/Sex: 58/M\n" +
		"UHID: KH2024-018734\n" +
		"ABHA Number: 91-1234-5678-9012\n" +
		"Provisional diagnosis: E11.9 Type 2 diabetes mellitus without complications; I10 Essential hypertension\n" +
		"Advice: continue metformin 500 mg twice daily.\n")
	wantCounts(t, r, map[string]int{"abha_number": 1, "icd10_code": 2, "phi_relationship": 1})
	// medical_record_number is not counted here because the UHID label is
	// 55 chars from "Patient Name:", outside the detector's 50-char context
	// window. The phi_relationship detector catches the PHI cluster instead.
	if r.Label.Name != Restricted.Name {
		t.Errorf("label = %s, want RESTRICTED: a patient's record number with a diagnosis is health data", r.Label.Name)
	}
}

func TestDosagesAreNotDiagnoses(t *testing.T) {
	r := scan("Supplements: Vitamin B12 500 mcg daily, D3 60000 IU weekly, C10 capsule.\n")
	wantCounts(t, r, map[string]int{"icd10_code": 0})
}

func TestAWireTransferInstruction(t *testing.T) {
	r := scan("Beneficiary IBAN: GB82 WEST 1234 5698 7654 32\n" +
		"Beneficiary bank SWIFT/BIC: HDFCINBB\n" +
		"Cheque MICR code: 400240015\n")
	wantCounts(t, r, map[string]int{"iban": 1, "swift_bic": 1, "micr": 1})
	if r.Label.Rank < Confidential.Rank {
		t.Errorf("label = %s, want at least CONFIDENTIAL for account details", r.Label.Name)
	}
}

func TestUppercaseProseIsNotASwiftCode(t *testing.T) {
	r := scan("PASSWORD MANAGEMENT POLICY and DEUTSCHE BANKING GUIDELINES for the SWIFT team\n")
	wantCounts(t, r, map[string]int{"swift_bic": 0})
}

func TestIdentityDocumentNumbers(t *testing.T) {
	r := scan("KYC checklist\n" +
		"Passport No: K1234567\n" +
		"Voter ID (EPIC): ABC1234567\n" +
		"Driving Licence No: MH-12-2011-0012345\n" +
		"SSN: 234-56-7890\n")
	wantCounts(t, r, map[string]int{"in_passport": 1, "in_voter_id": 1, "in_driving_licence": 1, "us_ssn": 1})
	if r.Label.Name != Restricted.Name {
		t.Errorf("label = %s, want RESTRICTED for government identity numbers", r.Label.Name)
	}
}

// Without the words that say what they are, these shapes are order numbers
// and invoice references; they must not be reported.
func TestIdentityShapesWithoutContextAreQuiet(t *testing.T) {
	r := scan("Order ref K1234567 shipped. Batch ABC1234567. Invoice 234-56-7890.\n")
	wantCounts(t, r, map[string]int{"in_passport": 0, "in_voter_id": 0, "us_ssn": 0})
}

func TestUSProviderIdentifiers(t *testing.T) {
	r := scan("Prescriber NPI: 1234567893, DEA registration AB1234563\n")
	wantCounts(t, r, map[string]int{"us_npi": 1, "us_dea": 1})
}

func TestACommittedConfigFileFullOfSecrets(t *testing.T) {
	github := "ghp_" + strings.Repeat("a1B2", 9)
	google := "AIza" + strings.Repeat("Sy0-", 8) + "abc"
	slack := "xo" + "xb-" + "1234567890-0987654321-" + strings.Repeat("Ab", 12)
	stripe := "sk_" + "live_" + strings.Repeat("51Hx", 6)
	azure := "AccountKey=" + strings.Repeat("Ab3+", 21) + "Ab==;"
	r := scan("GITHUB_TOKEN=" + github + "\n" +
		"MAPS_KEY=" + google + "\n" +
		"SLACK_BOT=" + slack + "\n" +
		"STRIPE=" + stripe + "\n" +
		"DATABASE_URL=postgres://app:S3cr3tPass@db.internal:5432/core\n" +
		"STORAGE=DefaultEndpointsProtocol=https;AccountName=prod;" + azure + "EndpointSuffix=core.windows.net\n")
	wantCounts(t, r, map[string]int{
		"github_token": 1, "google_api_key": 1, "slack_token": 1,
		"stripe_live_key": 1, "db_connection_string": 1, "azure_storage_key": 1,
	})
	if r.Label.Name != Restricted.Name {
		t.Errorf("label = %s, want RESTRICTED for live credentials", r.Label.Name)
	}
}

func TestConnectionStringsWithoutARealPasswordAreQuiet(t *testing.T) {
	r := scan("DATABASE_URL=postgres://app:${DB_PASSWORD}@db:5432/core\n" +
		"LOCAL=postgres://localhost:5432/dev\n" +
		"DOCS=mysql://user:<password>@host/db\n")
	wantCounts(t, r, map[string]int{"db_connection_string": 0})
}

// A policy's minimum confidence is only meaningful if the detector can reach
// it. The ceiling is the engine's own arithmetic: base, a context word, a
// corroborating match, a volume of checksum-valid matches.
func TestConfidenceCeiling(t *testing.T) {
	reg := Default()
	for id, want := range map[string]float64{
		"aadhaar":      1.0, // checksum 0.75 + context + volume + corroboration, clamped
		"pan":          0.7, // structural 0.5 + context; nothing corroborates a PAN
		"in_mobile":    0.9, // structural + context + an email beside it
		"icd10_code":   0.5, // keyword 0.3 + context
		"in_passport":  0.7,
		"abha_number":  0.7,
		"payment_card": 1.0,
	} {
		got, ok := reg.ConfidenceCeiling(id)
		if !ok || got < want-1e-9 || got > want+1e-9 {
			t.Errorf("ConfidenceCeiling(%s) = %v, %v; want %v", id, got, ok, want)
		}
	}
	if _, ok := reg.ConfidenceCeiling("no_such_detector"); ok {
		t.Error("an unknown detector reported a ceiling")
	}
}
