package detection

import (
	"fmt"
	"sort"
	"strings"
)

// Info is what the console says about one built-in detector: a line on what
// it finds, how a candidate is checked, which region issues it, and the
// reasons the sample tester gives when a candidate passes or fails.
//
// Product copy, kept beside the detectors so it is reviewed with them: each
// Validation line is a summary of the validator and evidence rules in
// detectors.go and validate*.go, and must change when they do.
type Info struct {
	ID          string `json:"id"`
	Description string `json:"description,omitempty"`
	Validation  string `json:"validation,omitempty"`
	// Region is India, Global or United States.
	Region string `json:"region,omitempty"`
	// Passed is the tester's reason for a candidate that counted.
	Passed string `json:"passed,omitempty"`
	// Failed is the tester's reason for a candidate the validator refused.
	// Empty for a detector with no validator worth naming: its rejected
	// candidates are not shown.
	Failed string `json:"failed,omitempty"`
	// Sample is a synthetic example value masked the way the detector masks
	// evidence ("XXXXXXXX0124"), so a reader sees what a match looks like in
	// an event. Never a value from anybody's data.
	Sample string `json:"sample,omitempty"`
}

// catalogue is keyed by detector id. A detector missing here still works; the
// console shows its id and no validation line.
var catalogue = map[string]Info{
	"aadhaar": {Description: "12-digit Indian resident ID, with or without spaces",
		Validation: "Verhoeff checksum; rejects numbers starting 0 or 1",
		Region:     "India", Passed: "Verhoeff checksum passed", Failed: "Failed the Verhoeff check, not counted"},
	"pan": {Description: "10-character permanent account number",
		Validation: "Format AAAAA9999A; 4th letter is a valid holder type; needs a PAN label nearby",
		Region:     "India", Passed: "Format valid and labelled nearby"},
	"gstin": {Description: "15-character GST registration number",
		Validation: "State code 01–38, embedded PAN and the mod-36 check character",
		Region:     "India", Passed: "State code, embedded PAN and check character valid", Failed: "Failed the GSTIN check character, not counted"},
	"ifsc": {Description: "11-character bank branch code",
		Validation: "Four letters, a zero, six letters or digits; needs a bank word nearby",
		Region:     "India", Passed: "Branch code shape valid and labelled nearby"},
	"in_bank_account": {Description: "9 to 18 digit Indian bank account number",
		Validation: "No checksum exists; needs an IFSC or an account label nearby",
		Region:     "India", Passed: "Account number with an IFSC or account label nearby"},
	"upi_vpa": {Description: "UPI payment address such as name@okhdfcbank",
		Validation: "The part after @ must be a known UPI handle",
		Region:     "India", Passed: "Known UPI handle"},
	"payment_card": {Description: "13–19 digit card numbers (PCI DSS)",
		Validation: "Luhn checksum and a length that fits the issuer prefix",
		Region:     "Global", Passed: "Luhn checksum and issuer prefix valid", Failed: "Failed the Luhn check, not counted"},
	"email": {Description: "Email addresses",
		Validation: "Valid address shape",
		Region:     "Global", Passed: "Valid address shape"},
	"in_mobile": {Description: "Indian mobile numbers, +91 optional",
		Validation: "10 digits starting 6–9; needs a phone label, an email nearby or +91",
		Region:     "India", Passed: "Mobile number with a label, an email nearby or +91"},
	"aws_access_key": {Description: "AWS access key IDs",
		Validation: "Known AKIA/ASIA prefixes; AWS's documentation keys are ignored",
		Region:     "Global", Passed: "Known AWS key prefix", Failed: "AWS documentation example key, not counted"},
	"private_key":       {Description: "PEM private keys", Validation: "The BEGIN … PRIVATE KEY header", Region: "Global", Passed: "Private key header found"},
	"jwt":               {Description: "JSON web tokens", Validation: "Three base64url parts starting eyJ", Region: "Global", Passed: "Token shape valid"},
	"github_token":      {Description: "GitHub personal and app tokens", Validation: "Known ghp_, gho_, ghs_ or github_pat_ prefixes", Region: "Global", Passed: "Known GitHub token prefix"},
	"google_api_key":    {Description: "Google API keys", Validation: "The AIza prefix and length", Region: "Global", Passed: "Known Google key prefix"},
	"slack_token":       {Description: "Slack tokens", Validation: "Known xoxb-, xoxp- and similar prefixes", Region: "Global", Passed: "Known Slack token prefix"},
	"stripe_live_key":   {Description: "Stripe live secret keys", Validation: "The sk_live_ or rk_live_ prefix", Region: "Global", Passed: "Known Stripe live key prefix"},
	"azure_storage_key": {Description: "Azure storage account keys", Validation: "An AccountKey= value of the right length", Region: "Global", Passed: "Azure account key shape valid"},
	"db_connection_string": {Description: "Database URLs that carry a password",
		Validation: "A database URL with a real password, not a placeholder",
		Region:     "Global", Passed: "Connection string with a password", Failed: "Placeholder password, not counted"},
	"iban": {Description: "International bank account numbers",
		Validation: "Known country, that country's length and the mod-97 check",
		Region:     "Global", Passed: "Country, length and mod-97 check valid", Failed: "Failed the IBAN mod-97 check, not counted"},
	"swift_bic": {Description: "SWIFT / BIC bank codes",
		Validation: "Bank, ISO country and location shape; needs a BIC label nearby",
		Region:     "Global", Passed: "BIC shape valid and labelled nearby"},
	"micr": {Description: "9-digit cheque MICR codes", Validation: "9 digits; needs the word MICR nearby", Region: "India", Passed: "Labelled MICR code"},
	"in_passport": {Description: "A letter followed by 7 digits",
		Validation: "Passport number format; needs the word passport nearby",
		Region:     "India", Passed: "Passport format and labelled nearby"},
	"in_voter_id": {Description: "Voter ID (EPIC) numbers", Validation: "Three letters and 7 digits; needs a word like voter or EPIC nearby", Region: "India", Passed: "EPIC format and labelled nearby"},
	"in_driving_licence": {Description: "Indian driving licence numbers",
		Validation: "State code, RTO, year 1950–2099, 7 digits; needs a licence label",
		Region:     "India", Passed: "Licence format valid and labelled nearby"},
	"us_ssn": {Description: "US Social Security numbers",
		Validation: "ddd-dd-dddd outside the ranges never issued; needs SSN nearby",
		Region:     "United States", Passed: "Issued range and labelled nearby"},
	"nhs_number": {Description: "UK NHS numbers",
		Validation: "10 digits, modulus 11; needs the word NHS nearby",
		Region:     "United Kingdom", Passed: "Check digit passed and labelled nearby", Failed: "Failed the NHS check digit, not counted"},
	"es_nif": {Description: "Spanish DNI and NIE numbers",
		Validation: "Check letter from the number mod 23; needs DNI, NIF or NIE nearby",
		Region:     "Spain", Passed: "Check letter passed and labelled nearby", Failed: "Wrong check letter, not counted"},
	"nl_bsn": {Description: "Dutch citizen service numbers",
		Validation: "9 digits, elfproef; needs BSN nearby",
		Region:     "Netherlands", Passed: "Elfproef passed and labelled nearby", Failed: "Failed the elfproef, not counted"},
	"abha_number":           {Description: "Ayushman Bharat health account numbers", Validation: "14 digits; needs a word like ABHA or health ID nearby", Region: "India", Passed: "ABHA format and labelled nearby"},
	"medical_record_number": {Description: "Hospital MRN / UHID numbers", Validation: "A value right after a label such as MRN, UHID or patient ID", Region: "Global", Passed: "Value after a medical record label"},
	"icd10_code":            {Description: "ICD-10 diagnosis codes", Validation: "ICD-10 shape; needs a word like diagnosis or ICD nearby", Region: "Global", Passed: "Code shape and a diagnosis label nearby"},
	"us_npi": {Description: "US national provider identifiers",
		Validation: "10 digits starting 1 or 2, Luhn check; needs an NPI label nearby",
		Region:     "United States", Passed: "Luhn check passed and labelled nearby", Failed: "Failed the NPI check digit, not counted"},
	"us_dea": {Description: "US DEA registration numbers",
		Validation: "Registrant letters and check digit; needs a DEA label nearby",
		Region:     "United States", Passed: "Check digit passed and labelled nearby", Failed: "Failed the DEA check digit, not counted"},
	"macros_present":   {Description: "Word, Excel or PowerPoint files that carry a VBA macro project", Validation: "The file contains a vbaProject.bin part", Region: "Global", Passed: "Macro project found"},
	"encrypted_file":   {Description: "Password-protected ZIP, Office and PDF files", Validation: "The file's own encryption marker", Region: "Global", Passed: "Encrypted file"},
	"phi_relationship": {Description: "Correlated patient health records (MRN/patient ID alongside diagnosis or clinician markers)", Validation: "Deterministic proximity clustering across at least two PHI entity classes", Region: "Global", Passed: "Multiple PHI classes found in proximity"},
}

// examples are synthetic values each masked by its detector's own
// redaction to make Info.Sample. Checksummed ones are built with this
// package's check-digit helpers so no real identifier is written down.
func examples() map[string]string {
	out := map[string]string{
		"pan":             "ABCPK1234F",
		"ifsc":            "HDFC0001234",
		"in_bank_account": "50100234567719",
		"upi_vpa":         "priya.n@okhdfcbank",
		"payment_card":    "4111111111111111",
		"email":           "priya.n@example.com",
		"in_mobile":       "+919876543210",
		"in_passport":     "J8369854",
		"in_voter_id":     "ABC1234567",
		"micr":            "400240015",
		"abha_number":     "91-2345-6789-0123",
		"us_ssn":          "123-45-6789",
		"aws_access_key":  "AKIAIOSFODNN7ABCDQ7X",
	}
	if c, ok := VerhoeffCheckDigit("23456789012"); ok {
		out["aadhaar"] = "2345 6789 012" + string(c)
	}
	if c, ok := GSTINCheckChar("27ABCPK1234F1Z"); ok {
		out["gstin"] = "27ABCPK1234F1Z" + string(c)
	}
	for i := 0; i < 100000; i++ {
		payload := fmt.Sprintf("%09d", 200000000+i)
		if d, ok := nhsCheckDigit(payload); ok {
			out["nhs_number"] = payload[:3] + " " + payload[3:6] + " " + payload[6:] + string(d)
			break
		}
	}
	out["es_nif"] = fmt.Sprintf("%08d%c", 12345678, nifLetters[12345678%23])
	for i := 100000000; i < 100010000; i++ {
		s := fmt.Sprintf("%d", i)
		if BSNValid(s) {
			out["nl_bsn"] = s
			break
		}
	}
	return out
}

// Catalogue describes each detector in ids, in the order given, with a
// masked sample where a synthetic example exists. An id this package has no
// copy for comes back with only its ID.
func Catalogue(ids []string) []Info {
	ex := examples()
	def := Default()
	out := make([]Info, 0, len(ids))
	for _, id := range ids {
		info := catalogue[id]
		info.ID = id
		if raw, ok := ex[id]; ok {
			if d, ok := def.byID[id].(*pattern); ok && d.redact != nil {
				info.Sample = d.redact(raw)
			}
		}
		out = append(out, info)
	}
	return out
}

// Without returns a registry with the named detectors left out, for a tenant
// that has switched some built-in identifiers off: they are not run at all,
// so they neither match nor corroborate anything. r itself is unchanged; when
// none of the ids is in r, r is returned as it is.
func (r *Registry) Without(ids ...string) *Registry {
	if len(ids) == 0 {
		return r
	}
	drop := make(map[string]bool, len(ids))
	for _, id := range ids {
		if _, ok := r.byID[id]; ok {
			drop[id] = true
		}
	}
	if len(drop) == 0 {
		return r
	}
	out := &Registry{byID: make(map[string]Detector, len(r.all))}
	for _, d := range r.all {
		if drop[d.ID()] {
			continue
		}
		out.byID[d.ID()] = d
		out.all = append(out.all, d)
	}
	return out
}

// Finding is one span the sample tester reports: a match that counted, or a
// candidate the detector's validator refused.
type Finding struct {
	Detector string
	// Start and End are byte offsets into the scanned text.
	Start, End int
	Counted    bool
	Reason     string
}

// Test runs the registry over a sample exactly as Scan does, and also names
// the candidates a checksum or format validator refused, so a person testing
// text sees why "4111 1111 1111 1112" is not a card. A refused candidate is
// reported only where the detector has a Failed reason in the catalogue and
// no counted match covers the same text; of two refused candidates that
// overlap, the longer is kept.
func (r *Registry) Test(text string, opt Options) ([]Finding, Result) {
	res := r.Scan(text, opt)
	if opt.MaxBytes > 0 && len(text) > opt.MaxBytes {
		text = text[:opt.MaxBytes]
	}
	out := make([]Finding, 0, len(res.Matches))
	for _, m := range res.Matches {
		out = append(out, Finding{Detector: m.Detector, Start: m.Offset, End: m.Offset + m.Length,
			Counted: true, Reason: reasonPassed(m.Detector)})
	}
	var refused []Finding
	for _, d := range r.all {
		p, ok := d.(*pattern)
		if !ok || p.validate == nil {
			continue
		}
		why := catalogue[p.id].Failed
		if why == "" {
			continue
		}
		for _, loc := range p.candidate.FindAllStringIndex(text, -1) {
			if p.validate(text[loc[0]:loc[1]]) {
				continue
			}
			refused = append(refused, Finding{Detector: p.id, Start: loc[0], End: loc[1], Reason: why})
		}
	}
	sort.SliceStable(refused, func(i, j int) bool {
		li, lj := refused[i].End-refused[i].Start, refused[j].End-refused[j].Start
		if li != lj {
			return li > lj
		}
		return refused[i].Start < refused[j].Start
	})
	for _, f := range refused {
		clash := false
		for _, k := range out {
			if f.Start < k.End && k.Start < f.End {
				clash = true
				break
			}
		}
		if !clash {
			out = append(out, f)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out, res
}

func reasonPassed(id string) string {
	if why := catalogue[id].Passed; why != "" {
		return why
	}
	if strings.HasPrefix(id, CustomPrefix) {
		return "Matched your detector"
	}
	return "Matched"
}
