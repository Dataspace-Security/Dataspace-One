package detection

import "strings"

// plainNames is what a person at the keyboard reads for a detector id. Kept
// in step with the console's own DETECTOR_LABELS (web/console/src/lib/
// policyForm.ts): the block prompt on the device and the policy an
// administrator wrote should name the same data type the same way.
var plainNames = map[string]string{
	"aadhaar":               "Aadhaar number",
	"pan":                   "PAN",
	"gstin":                 "GSTIN",
	"ifsc":                  "IFSC code",
	"payment_card":          "Payment card number",
	"in_bank_account":       "Indian bank account number",
	"upi_vpa":               "UPI ID",
	"in_mobile":             "Indian mobile number",
	"email":                 "Email address",
	"aws_access_key":        "AWS access key",
	"private_key":           "Private key",
	"jwt":                   "JSON web token",
	"in_passport":           "Indian passport number",
	"in_voter_id":           "Voter ID (EPIC)",
	"in_driving_licence":    "Indian driving licence",
	"iban":                  "IBAN",
	"swift_bic":             "SWIFT / BIC code",
	"micr":                  "MICR code",
	"abha_number":           "ABHA health ID",
	"medical_record_number": "Medical record number (MRN / UHID)",
	"icd10_code":            "Diagnosis code (ICD-10)",
	"us_ssn":                "US Social Security number",
	"nhs_number":            "NHS number",
	"es_nif":                "Spanish NIF",
	"nl_bsn":                "Dutch BSN",
	"us_npi":                "US provider ID (NPI)",
	"us_dea":                "US DEA registration",
	"github_token":          "GitHub token",
	"google_api_key":        "Google API key",
	"slack_token":           "Slack token",
	"stripe_live_key":       "Stripe live key",
	"azure_storage_key":     "Azure storage key",
	"db_connection_string":  "Database password in a connection string",
	"macros_present":        "Office document with macros",
	"encrypted_file":        "Password-protected file",
	"phi_relationship":      "Patient health cluster (PHI)",
}

// PlainName is the name a person reads for a detector id. A tenant's own
// detector ("custom_customer_id") reads as its id without the prefix, with
// underscores as spaces; anything else unknown reads as its id.
func PlainName(id string) string {
	if n, ok := plainNames[id]; ok {
		return n
	}
	if rest, ok := strings.CutPrefix(id, CustomPrefix); ok && rest != "" {
		return strings.ReplaceAll(rest, "_", " ")
	}
	return id
}

// placeholderTags are the typed placeholders an AI prompt's redaction uses:
// "[AADHAAR-1]" tells the assistant (and the person reading its answer)
// what kind of thing was there, where "XXXX-XXXX-1234" or "[redacted]"
// tells it nothing and invites it to guess.
var placeholderTags = map[string]string{
	"aadhaar":               "AADHAAR",
	"pan":                   "PAN",
	"gstin":                 "GSTIN",
	"ifsc":                  "IFSC",
	"payment_card":          "CARD",
	"in_bank_account":       "BANK-ACCOUNT",
	"upi_vpa":               "UPI-ID",
	"in_mobile":             "PHONE",
	"email":                 "EMAIL",
	"aws_access_key":        "AWS-KEY",
	"private_key":           "PRIVATE-KEY",
	"jwt":                   "TOKEN",
	"in_passport":           "PASSPORT",
	"in_voter_id":           "VOTER-ID",
	"in_driving_licence":    "DRIVING-LICENCE",
	"iban":                  "IBAN",
	"swift_bic":             "SWIFT-CODE",
	"micr":                  "MICR",
	"abha_number":           "ABHA",
	"medical_record_number": "MRN",
	"icd10_code":            "DIAGNOSIS",
	"us_ssn":                "SSN",
	"nhs_number":            "NHS",
	"es_nif":                "NIF",
	"nl_bsn":                "BSN",
	"us_npi":                "NPI",
	"us_dea":                "DEA",
	"github_token":          "GITHUB-TOKEN",
	"google_api_key":        "API-KEY",
	"slack_token":           "SLACK-TOKEN",
	"stripe_live_key":       "STRIPE-KEY",
	"azure_storage_key":     "AZURE-KEY",
	"db_connection_string":  "DB-PASSWORD",
}

// PlaceholderTag is the upper-case tag a typed placeholder uses for a
// detector id. Unknown ids -- a tenant's own detectors, a newer content
// pack's -- are derived from the id itself, upper-cased, with anything but
// letters and digits as a hyphen, and capped so a long id cannot bloat the
// prompt. Never empty.
func PlaceholderTag(id string) string {
	if t, ok := placeholderTags[id]; ok {
		return t
	}
	id = strings.TrimPrefix(id, CustomPrefix)
	var b strings.Builder
	dash := false
	for _, r := range strings.ToUpper(id) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
		if b.Len() >= 24 {
			break
		}
	}
	tag := strings.TrimRight(b.String(), "-")
	if tag == "" {
		return "REDACTED"
	}
	return tag
}
