package detection

import (
	"regexp"
	"strings"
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
	// redact produces the masked form retained as evidence.
	redact func(raw string) string
}

func (p *pattern) ID() string { return p.id }

func (p *pattern) Find(text string) []Match {
	locs := p.candidate.FindAllStringIndex(text, -1)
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

// knownUPIHandles keeps the UPI detector from swallowing every email address.
// Not exhaustive; extend from the NPCI PSP list.
var knownUPIHandles = map[string]bool{
	"okhdfcbank": true, "okicici": true, "oksbi": true, "okaxis": true,
	"ybl": true, "ibl": true, "axl": true, "paytm": true, "apl": true,
	"upi": true, "airtel": true, "freecharge": true, "jupiteraxis": true,
}

func builtins() []Detector {
	return []Detector{
		// --- Indian identifiers -------------------------------------------
		&pattern{
			id:        "aadhaar",
			candidate: regexp.MustCompile(`\b\d{4}[ -]?\d{4}[ -]?\d{4}\b`),
			validate:  func(raw string) bool { return AadhaarValid(digitsOnly(raw)) },
			base:      ConfChecksum,
			context:   []string{"aadhaar", "aadhar", "uid", "uidai", "आधार"},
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
			redact:    maskAllButLast(4),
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
			redact:    maskAllButLast(4),
		},
		&pattern{
			id:        "in_bank_account",
			candidate: regexp.MustCompile(`\b\d{9,18}\b`),
			validate:  func(raw string) bool { return !allSameDigit(raw) },
			// No universal checksum exists for Indian account numbers. On its
			// own this detector is close to useless; policies should require a
			// co-occurring IFSC or an explicit keyword.
			base:    ConfKeyword,
			context: []string{"account", "a/c", "acct", "account no", "bank"},
			redact:  maskAllButLast(4),
		},
		&pattern{
			id:        "upi_vpa",
			candidate: regexp.MustCompile(`\b[a-zA-Z0-9._-]{2,64}@([a-zA-Z][a-zA-Z0-9]{1,32})\b`),
			validate: func(raw string) bool {
				at := strings.LastIndexByte(raw, '@')
				return at > 0 && knownUPIHandles[strings.ToLower(raw[at+1:])]
			},
			base:    ConfStructural,
			context: []string{"upi", "vpa", "virtual payment", "pay to"},
			redact:  maskAllButLast(6),
		},

		// --- Payment ------------------------------------------------------
		&pattern{
			id:        "payment_card",
			candidate: regexp.MustCompile(`\b(?:\d{4}[ -]?){3}\d{1,4}\b`),
			validate:  func(raw string) bool { return LuhnValid(digitsOnly(raw)) },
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
			id:        "in_mobile",
			candidate: regexp.MustCompile(`\b(?:\+?91[ -]?)?[6-9]\d{9}\b`),
			validate:  func(raw string) bool { return !allSameDigit(digitsOnly(raw)) },
			base:      ConfStructural,
			context:   []string{"mobile", "phone", "contact", "whatsapp", "cell"},
			redact:    maskAllButLast(4),
		},

		// --- Technical secrets --------------------------------------------
		&pattern{
			id:        "aws_access_key",
			candidate: regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b`),
			base:      ConfChecksum, // the prefix is a strong signal on its own
			context:   []string{"aws", "access key", "secret", "credentials"},
			redact:    maskAllButLast(4),
		},
		&pattern{
			id:        "private_key",
			candidate: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			base:      ConfChecksum,
			redact:    maskAll,
		},
		&pattern{
			id:        "jwt",
			candidate: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
			base:      ConfStructural,
			context:   []string{"token", "bearer", "authorization", "jwt"},
			redact:    maskAll,
		},
	}
}
