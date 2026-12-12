package detection

import (
	"regexp"
	"strings"
	"sync"
)

// pattern is the standard three-part detector from docs/DETECTION.md §2a: a
// deliberately over-matching candidate regex, a validator that kills most false
// positives, and context terms that adjust confidence.
type pattern struct {
	id string
	// candidate over-matches on purpose; validate does the real work.
	candidate *regexp.Regexp
	// validate receives the raw matched text. nil means structural-only.
	validate func(raw string) bool
	// base confidence before context scoring.
	base float64
	// positive terms near a match raise confidence.
	context []string
	// requireEvidence drops a match that has nothing going for it but its shape.
	//
	// For detectors whose shape is common in ordinary files: a ten-character
	// uppercase token, or five letters and four digits, or ten digits beginning
	// 6-9, occur in product codes, build constants, air waybills, and asset tags
	// by the thousand. Evidence is a context term, a corroborating match from
	// corroboratedBy, or the match's own text via evident.
	requireEvidence bool
	// corroboratedBy names detectors whose presence within the context window
	// is evidence for this one.
	//
	// Deliberately one-directional and deliberately short. Each entry is a claim
	// that finding B beside A makes A more likely to be what it looks like, and
	// that claim has to be true in the direction it is written: an address
	// beside a ten-digit number says the number is a phone, while a phone number
	// beside an address says nothing new about the address.
	corroboratedBy []string
	// evident reports whether a particular match carries enough in its own text
	// to stand without context or corroboration -- a country code on a phone
	// number, say.
	evident func(raw string) bool
	// label, when set, is the classification a match raises the content to
	// (a tenant's "anything mentioning Project Falcon is restricted").
	label *Label
	// window widens how far context terms are looked for, for a detector
	// whose label sits further off than usual: "Diagnosis:" heads a line of
	// several codes. 0 keeps Options.ContextWindow.
	window int
	// minCluster is how many matches a document needs before an unevidenced
	// match of this detector counts, for validators weak enough to be satisfied
	// by chance.
	//
	// Verhoeff accepts one in ten random twelve-digit strings, so a single
	// isolated hit in a log file or a column of transaction references is more
	// likely to be luck than an Aadhaar number. A cluster is not. Zero means no
	// clustering is required.
	minCluster int
	// redact produces the masked form retained as evidence.
	redact func(raw string) string

	// lit is a literal every candidate match must contain, found once from
	// the regex's syntax tree (requiredLiteral). Text without it cannot
	// match, so the regex is not run: the result is identical, only faster.
	litOnce sync.Once
	lit     string
	// win lets a long text be searched only where a match could be
	// (findWindowed); found once with lit.
	win window
}

func (p *pattern) ID() string { return p.id }

func (p *pattern) Find(text string) []Match {
	p.litOnce.Do(func() {
		p.lit = requiredLiteral(p.candidate)
		p.win = windowOf(p.candidate)
	})
	if p.lit != "" && !strings.Contains(text, p.lit) {
		return nil
	}
	var locs [][]int
	if p.win.ok && len(text) >= windowedMinBytes {
		locs = findWindowed(p.candidate, p.win, text)
	} else {
		locs = p.candidate.FindAllStringIndex(text, -1)
	}
	if locs == nil {
		return nil
	}
	out := make([]Match, 0, len(locs))
	for _, loc := range locs {
		raw := text[loc[0]:loc[1]]
		if p.validate != nil && !p.validate(raw) {
			continue
		}
		m := Match{
			Detector:   p.id,
			Offset:     loc[0],
			Length:     loc[1] - loc[0],
			Confidence: p.base,
		}
		if p.redact != nil {
			m.Redacted = p.redact(raw)
		}
		out = append(out, m)
	}
	return out
}

// maskAllButLast keeps the trailing n characters, which is enough for a human to
// correlate an incident with a record they already hold, and not enough to be a
// copy of the identifier.
func maskAllButLast(n int) func(string) string {
	return func(raw string) string {
		trimmed := strings.Map(func(r rune) rune {
			if r == ' ' || r == '-' {
				return -1
			}
			return r
		}, raw)
		if len(trimmed) <= n {
			return strings.Repeat("X", len(trimmed))
		}
		return strings.Repeat("X", len(trimmed)-n) + trimmed[len(trimmed)-n:]
	}
}

func maskAll(raw string) string { return strings.Repeat("X", len(raw)) }

// MaxVisibleMaskedChars is the most characters any detector's redaction
// leaves readable (maskAllButLast(6)).
const MaxVisibleMaskedChars = 6

// EnsureMasked returns a redacted value as it is when it already has the
// shape every detector's redaction produces -- mask characters with at most
// MaxVisibleMaskedChars left readable -- and masks it again, keeping the
// last four, when it does not.
//
// For whoever shows evidence a device sent. The device masks before the
// value leaves it, and that is the rule; but a device is a program on
// somebody's laptop, an older or altered one can send anything in the
// "redacted" field, and the console must never be the place a full
// identifier is finally shown.
func EnsureMasked(value string) string {
	visible := 0
	for _, r := range value {
		switch r {
		case 'X', 'x', '*', '•', ' ', '-':
		default:
			visible++
		}
	}
	if visible <= MaxVisibleMaskedChars {
		return value
	}
	// maskAllButLast's shape, counted in characters rather than bytes: the
	// value is untrusted and may not be ASCII.
	var kept []rune
	for _, r := range value {
		if r != ' ' && r != '-' {
			kept = append(kept, r)
		}
	}
	return strings.Repeat("X", len(kept)-4) + string(kept[len(kept)-4:])
}

// knownUPIHandles keeps the UPI detector from swallowing every email address.
// Not exhaustive; extend from the NPCI PSP list.
// defaultUPIHandles is the shipped set. A content pack adds to it; see
// TableUPIHandles in extend.go for why that has to be possible without a release.
var defaultUPIHandles = map[string]bool{
	"okhdfcbank": true, "okicici": true, "oksbi": true, "okaxis": true,
	"ybl": true, "ibl": true, "axl": true, "paytm": true, "apl": true,
	"upi": true, "airtel": true, "freecharge": true, "jupiteraxis": true,
}

func builtinsWith(t tables) []Detector {
	return []Detector{
		// --- Indian identifiers -------------------------------------------
		&pattern{
			id:        "aadhaar",
			candidate: regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`),
			validate:  func(raw string) bool { return AadhaarValid(digitsOnly(raw)) },
			base:      ConfChecksum,
			context:   []string{"aadhaar", "aadhar", "uid", "uidai", "आधार"},
			// A lone Verhoeff-valid number with nothing calling it an Aadhaar is
			// as likely to be a transaction reference: one twelve-digit string
			// in ten passes the checksum by chance. Two of them is a column.
			minCluster: 2,
			// UIDAI guidance prohibits retaining full Aadhaar numbers, so
			// redaction here is a legal requirement, not a preference.
			redact: maskAllButLast(4),
		},
		&pattern{
			id:        "pan",
			candidate: regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`),
			validate:  PANStructureValid,
			base:      ConfStructural,
			context:   []string{"pan", "permanent account", "income tax", "itr"},
			// PAN carries no checksum at all, so AAAAA9999A is the whole of
			// the evidence -- and it is also the shape of a product code, an
			// asset tag, and half the serial numbers in a warehouse.
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:        "gstin",
			candidate: regexp.MustCompile(`\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]{3}\b`),
			validate:  GSTINValid,
			base:      ConfChecksum,
			context:   []string{"gst", "gstin", "goods and services"},
			redact:    maskAllButLast(4),
		},
		&pattern{
			id:        "ifsc",
			candidate: regexp.MustCompile(`\b[A-Z]{4}0[A-Z0-9]{6}\b`),
			validate:  IFSCValid,
			base:      ConfStructural,
			context:   []string{"ifsc", "neft", "rtgs", "branch", "bank"},
			// Four letters, a zero, six alphanumerics. Source repositories and
			// build manifests are full of tokens in exactly that shape.
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:        "in_bank_account",
			candidate: regexp.MustCompile(`\b\d{9,18}\b`),
			validate:  func(raw string) bool { return !allSameDigit(raw) },
			// No universal checksum exists for Indian account numbers. On its
			// own this detector is close to useless; policies should require a
			// co-occurring IFSC or an explicit keyword.
			base:            ConfKeyword,
			context:         []string{"account", "a/c", "acct", "account no", "bank"},
			requireEvidence: true,
			// An IFSC exists for one purpose: to route a payment to an account
			// number. A long digit string beside one is that account number
			// whether or not anything spells the word out, and remittance
			// advices -- the documents that carry both -- routinely do not.
			corroboratedBy: []string{"ifsc"},
			redact:         maskAllButLast(4),
		},
		&pattern{
			id:        "upi_vpa",
			candidate: regexp.MustCompile(`\b[a-zA-Z0-9._-]{2,64}@([a-zA-Z][a-zA-Z0-9]{1,32})\b`),
			validate: func(raw string) bool {
				at := strings.LastIndexByte(raw, '@')
				return at > 0 && t.upiHandles[strings.ToLower(raw[at+1:])]
			},
			base:    ConfStructural,
			context: []string{"upi", "vpa", "virtual payment", "pay to"},
			redact:  maskAllButLast(6),
		},

		// --- Payment ------------------------------------------------------
		&pattern{
			id:        "payment_card",
			candidate: regexp.MustCompile(`\b(?:\d{4}[ -]?){3}\d{1,4}\b`),
			validate:  func(raw string) bool { return CardNumberValid(digitsOnly(raw)) },
			base:      ConfChecksum,
			context:   []string{"card", "credit", "debit", "visa", "mastercard", "rupay", "cvv", "expiry"},
			redact:    maskAllButLast(4),
		},

		// --- Contact ------------------------------------------------------
		&pattern{
			id:        "email",
			candidate: regexp.MustCompile(`\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b`),
			base:      ConfStructural,
			context:   []string{"email", "e-mail", "contact", "mail id"},
			redact:    maskAllButLast(0),
		},
		&pattern{
			id: "in_mobile",
			// Two alternatives rather than an optional `\+?`, because a leading
			// `\b` can never match in front of a `+`: both the space before it
			// and the plus itself are non-word characters, so there is no
			// boundary there. The old pattern silently matched "+919876543210"
			// as the bare digits "919876543210" and threw the country code away
			// — which is the one part of it that proves it is a phone number.
			candidate: regexp.MustCompile(`\+91[ -]?[6-9]\d{9}\b|\b(?:91[ -]?)?[6-9]\d{9}\b`),
			validate:  func(raw string) bool { return !allSameDigit(digitsOnly(raw)) },
			base:      ConfStructural,
			context:   []string{"mobile", "phone", "contact", "whatsapp", "cell"},
			// Ten digits beginning 6-9 is an Indian mobile number. It is also an
			// air waybill, an order reference, and a Prometheus counter, and
			// nothing in the digits tells them apart -- this detector was the
			// corpus's worst at 63% precision, every false positive of it coming
			// from machine-generated output.
			requireEvidence: true,
			// What does tell them apart is the company the number keeps. In a
			// customer export every row carries an address beside the number; in
			// a warehouse report the neighbours are SKUs and order references.
			//
			// Not reciprocal: an address is already unambiguous on its own, so a
			// phone number beside one tells us nothing we did not know.
			corroboratedBy: []string{"email"},
			// A *written* country code is proof by itself: nobody puts +91 in
			// front of a consignment number. Written is the operative word --
			// twelve bare digits that happen to begin 91 is a counter, and
			// accepting those put every metric in a Prometheus dump back in.
			evident: func(raw string) bool {
				if strings.HasPrefix(raw, "+") {
					return true
				}
				return len(raw) > 2 && raw[0] == '9' && raw[1] == '1' &&
					(raw[2] == ' ' || raw[2] == '-')
			},
			redact: maskAllButLast(4),
		},

		// --- Technical secrets --------------------------------------------
		&pattern{
			id:        "aws_access_key",
			candidate: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`),
			// AWS's published documentation keys all end in EXAMPLE, and they
			// are copied into runbooks and READMEs everywhere. A real key is
			// random, so the string cannot appear in one by accident.
			validate: func(raw string) bool { return !strings.Contains(raw, "EXAMPLE") },
			base:     ConfChecksum, // the prefix is a strong signal on its own
			context:  []string{"aws", "access key", "secret", "credentials"},
			redact:   maskAllButLast(4),
		},
		&pattern{
			id:        "private_key",
			candidate: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "jwt",
			candidate: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`),
			base:      ConfStructural,
			context:   []string{"token", "bearer", "authorization", "jwt"},
			redact:    maskAll,
		},

		// --- More technical secrets -----------------------------------------
		// Vendor prefixes make these near-certain on their own.
		&pattern{
			id:        "github_token",
			candidate: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "google_api_key",
			candidate: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "slack_token",
			candidate: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "stripe_live_key",
			candidate: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "azure_storage_key",
			candidate: regexp.MustCompile(`AccountKey=[A-Za-z0-9+/]{86}==`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id: "db_connection_string",
			// Only with a password in it: a URL naming a database host is
			// configuration, one carrying the password is a credential.
			candidate: regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|sqlserver|mssql)://[^\s:@/]+:[^\s@/]+@[^\s/:,;"']+`),
			validate:  connectionPasswordReal,
			base:      ConfChecksum,
			redact:    maskAll,
		},

		// --- Banking (international) --------------------------------------
		&pattern{
			id:        "iban",
			candidate: regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`),
			validate:  IBANValid,
			base:      ConfChecksum,
			context:   []string{"iban", "account", "beneficiary", "bank"},
			redact:    maskAllButLast(4),
		},
		&pattern{
			id:        "swift_bic",
			candidate: regexp.MustCompile(`\b[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b`),
			validate:  SWIFTValid,
			base:      ConfStructural,
			// Eight capital letters with a country code in the middle is also
			// DEUTSCHE (SC) and a good part of any headline, so the label is
			// required -- and "swift" alone is not one: it is a team, a car and
			// a programming language.
			context:         []string{"bic", "swift code", "swift/bic", "swift bic", "bic code", "swift no"},
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:              "micr",
			candidate:       regexp.MustCompile(`\b\d{9}\b`),
			validate:        func(raw string) bool { return !allSameDigit(raw) },
			base:            ConfStructural,
			context:         []string{"micr", "micr code"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},

		// --- Identity documents ---------------------------------------------
		&pattern{
			id:              "in_passport",
			candidate:       regexp.MustCompile(`\b[A-PR-WY][1-9]\d{5}[1-9]\b`),
			base:            ConfStructural,
			context:         []string{"passport", "passport no", "passport number"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},
		&pattern{
			id:              "in_voter_id",
			candidate:       regexp.MustCompile(`\b[A-Z]{3}\d{7}\b`),
			base:            ConfStructural,
			context:         []string{"voter", "epic", "election", "electoral"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},
		&pattern{
			id:              "in_driving_licence",
			candidate:       regexp.MustCompile(`\b[A-Z]{2}[ -]?\d{2}[ -]?\d{4}[ -]?\d{7}\b`),
			validate:        DrivingLicenceINValid,
			base:            ConfStructural,
			context:         []string{"driving licence", "driving license", "dl no", "licence no", "license no"},
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:              "us_ssn",
			candidate:       regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
			validate:        SSNValid,
			base:            ConfStructural,
			context:         []string{"ssn", "social security"},
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},

		// --- Healthcare -----------------------------------------------------
		&pattern{
			id:        "abha_number",
			candidate: regexp.MustCompile(`\b\d{2}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`),
			validate: func(raw string) bool {
				d := digitsOnly(raw)
				return len(d) == 14 && !allSameDigit(d)
			},
			base: ConfStructural,
			// The Ayushman Bharat Health Account number; fourteen digits are
			// also a bank account or a tracking number without the label.
			context:         []string{"abha", "health id", "ayushman", "abdm", "health account"},
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id: "medical_record_number",
			// Hospital numbering is local -- KH2024-018734, 23/IP/0457 -- so
			// the label is part of the match: a value only counts beside the
			// words a hospital prints in front of it.
			candidate: regexp.MustCompile(`(?i)\b(?:mrn|uhid|medical record (?:no|number)|patient id|hospital (?:no|number)|ipd? no|opd? no|cr no)\.?\s*[:#-]?\s*[A-Za-z0-9/_-][A-Za-z0-9/_-]{4,19}\b`),
			validate: func(raw string) bool {
				return strings.IndexAny(raw[len(raw)-5:], "0123456789") >= 0
			},
			base:    ConfStructural,
			context: []string{"patient", "hospital", "admission", "discharge"},
			redact:  maskAllButLast(4),
		},
		&pattern{
			id:        "icd10_code",
			candidate: regexp.MustCompile(`\b[A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?\b`),
			base:      ConfKeyword,
			// B12, C10 and E11 are also a vitamin, a capsule and a grid
			// reference; only a diagnosis makes them diagnoses. Diagnosis lines
			// carry several codes, so the label is looked for further out.
			context:         []string{"icd", "icd-10", "icd10", "diagnosis", "diagnosed", "dx", "impression"},
			window:          200,
			requireEvidence: true,
			redact:          maskAll,
		},
		&pattern{
			id:              "us_npi",
			candidate:       regexp.MustCompile(`\b[12]\d{9}\b`),
			validate:        NPIValid,
			base:            ConfChecksum,
			context:         []string{"npi", "provider", "prescriber", "physician"},
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:              "us_dea",
			candidate:       regexp.MustCompile(`\b[A-Z][A-Z9]\d{7}\b`),
			validate:        DEAValid,
			base:            ConfChecksum,
			context:         []string{"dea", "prescriber", "registration"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},

		// --- NHS and EU national identifiers --------------------------------
		&pattern{
			id:        "nhs_number",
			candidate: regexp.MustCompile(`\b\d{3}[ -]?\d{3}[ -]?\d{4}\b`),
			validate:  func(raw string) bool { return NHSValid(digitsOnly(raw)) },
			base:      ConfChecksum,
			context:   []string{"nhs", "nhs number", "national health"},
			// Ten digits with a modulus-11 check still collide with order
			// numbers. The words beside it are what make it an NHS number.
			requireEvidence: true,
			redact:          maskAllButLast(4),
		},
		&pattern{
			id:              "es_nif",
			candidate:       regexp.MustCompile(`\b(?:[XYZ]\d{7}|\d{8})[ -]?[A-Z]\b`),
			validate:        SpanishNIFValid,
			base:            ConfChecksum,
			context:         []string{"dni", "nif", "nie", "documento nacional"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},
		&pattern{
			id:              "nl_bsn",
			candidate:       regexp.MustCompile(`\b\d{9}\b`),
			validate:        func(raw string) bool { return BSNValid(digitsOnly(raw)) },
			base:            ConfChecksum,
			context:         []string{"bsn", "burgerservicenummer", "sofinummer"},
			requireEvidence: true,
			redact:          maskAllButLast(3),
		},

		// --- Active content -------------------------------------------------
		macroDetector{},
		encryptedDetector{},

		// --- Healthcare PHI relationship/proximity -------------------------
		PHIRelationshipDetector{},
	}
}

// widened is implemented by detectors with their own context window.
type widened interface{ contextWindow() int }

func (p *pattern) contextWindow() int { return p.window }

// connectionPasswordReal reports whether a connection string's password is
// a value rather than a placeholder: ${VAR}, <password>, "password".
func connectionPasswordReal(raw string) bool {
	rest := raw[strings.Index(raw, "://")+3:]
	at := strings.LastIndexByte(rest, '@')
	colon := strings.IndexByte(rest, ':')
	if at < 0 || colon < 0 || colon > at {
		return false
	}
	pw := strings.ToLower(rest[colon+1 : at])
	if strings.ContainsAny(pw, "${}<>*%") {
		return false
	}
	switch pw {
	case "", "password", "pass", "passwd", "pwd", "secret", "changeme", "xxx", "xxxx", "xxxxxx":
		return false
	}
	return true
}
