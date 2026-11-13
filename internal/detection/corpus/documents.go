package corpus

import (
	"fmt"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
)

// The documents below are written to look like what actually sits on an
// endpoint at an Indian bank or NBFC, because that is the fleet this product is
// sold into. A corpus of bare identifiers on their own lines would score far
// better and prove far less: almost every false positive in a real deployment
// comes from surrounding text, not from the identifier.

func positives(g *gen) []Document {
	var docs []Document

	// --- Customer records -------------------------------------------------

	aadhaar := g.AadhaarSpaced()
	pan := g.PAN()
	docs = append(docs, Document{
		Name: "kyc-onboarding-form",
		Kind: Positive,
		Note: "The core case. A completed KYC form is the single most common restricted document on a bank endpoint.",
		Text: fmt.Sprintf(`CUSTOMER ONBOARDING — INDIVIDUAL

Branch: Andheri East            Date: 14/02/2026
Relationship Manager: %s

Applicant name       : %s
Father's name        : %s
Date of birth        : 09/11/1991
Aadhaar number       : %s
PAN                  : %s
Mobile               : %s
Email                : %s

Address: 402, Sai Residency, Marol Naka, Mumbai 400059

Documents collected: Aadhaar (photocopy, self-attested), PAN card,
latest electricity bill, two passport photographs.

Verified by branch officer. CIF created.
`, g.Name(), g.Name(), g.Name(), aadhaar, pan, g.Mobile(), g.Email()),
		WantLabel:  detection.Restricted,
		WantCounts: map[string]int{"aadhaar": 1, "pan": 1, "in_mobile": 1, "email": 1},
	})

	ifsc := g.IFSC()
	acct := g.Account()
	docs = append(docs, Document{
		Name: "loan-application-summary",
		Kind: Positive,
		Note: "Account number plus IFSC plus PAN. The account detector is near-useless alone; here it has the context that should lift it over the threshold.",
		Text: fmt.Sprintf(`PERSONAL LOAN — APPLICATION SUMMARY

Applicant      : %s
PAN            : %s
Mobile         : %s

Disbursal account
  Bank         : Bharat Financial
  Account no   : %s
  IFSC         : %s

Sanctioned amount  : INR 8,50,000
Tenure             : 60 months
ROI                : 11.25%% reducing

Credit bureau score pulled 2026-02-14. Approved by regional credit.
`, g.Name(), g.PAN(), g.Mobile(), acct, ifsc),
		WantLabel: detection.Restricted,
		WantCounts: map[string]int{
			"pan": 1, "ifsc": 1, "in_bank_account": 1, "in_mobile": 1,
		},
	})

	// --- Bulk data --------------------------------------------------------

	var export strings.Builder
	export.WriteString("customer_id,name,email,mobile,city\n")
	const exportRows = 40
	for i := 0; i < exportRows; i++ {
		fmt.Fprintf(&export, "C%05d,%s,%s,%s,%s\n",
			100000+i, g.Name(), g.Email(), g.Mobile(),
			g.pick([]string{"Mumbai", "Pune", "Bengaluru", "Chennai", "Kolkata", "Indore"}))
	}
	docs = append(docs, Document{
		Name: "customer-export.csv",
		Kind: Positive,
		Note: "No regulated identifier anywhere in it, and it is still a customer list. This is what the volume rule exists for.",
		Text: export.String(),
		// Not RESTRICTED: there is no Aadhaar, PAN, or card here. Calling a
		// contact list restricted would make the label meaningless on the
		// documents that really are.
		WantLabel: detection.Confidential,
		WantCounts: map[string]int{
			"email": exportRows, "in_mobile": exportRows,
		},
	})

	var seeding strings.Builder
	seeding.WriteString("AADHAAR SEEDING — PENDING BATCH 2026-02-14\ncif,aadhaar,status\n")
	const seedRows = 15
	for i := 0; i < seedRows; i++ {
		fmt.Fprintf(&seeding, "CIF%06d,%s,pending\n", 400000+i, g.Aadhaar())
	}
	docs = append(docs, Document{
		Name:      "aadhaar-seeding-batch.csv",
		Kind:      Positive,
		Note:      "A bulk Aadhaar file — the worst thing that can leave a bank endpoint, and the case the +0.10 volume bump is tuned for.",
		Text:      seeding.String(),
		WantLabel: detection.Restricted,
		WantCounts: map[string]int{
			"aadhaar": seedRows,
			// The six-digit CIF prefix is not long enough for the account
			// detector, and the row numbers are not either.
		},
	})

	var cards strings.Builder
	cards.WriteString("CARD SETTLEMENT — RECONCILIATION EXPORT\nterminal,card,amount,rrn\n")
	const cardRows = 12
	for i := 0; i < cardRows; i++ {
		fmt.Fprintf(&cards, "TID%04d,%s,%d.00,%s\n", 2100+i, g.CardSpaced(), 500+i*37, g.digits(12))
	}
	docs = append(docs, Document{
		Name:      "card-settlement-recon.csv",
		Kind:      Positive,
		Note:      "PCI-DSS scope leaving an endpoint as a spreadsheet, which is how it usually leaves.",
		Text:      cards.String(),
		WantLabel: detection.Restricted,
		WantCounts: map[string]int{
			"payment_card": cardRows,
			// The 12-digit RRNs are account-shaped, and "card" is in the
			// heading rather than beside them, so they should stay below the
			// confidence floor.
		},
	})

	// --- Business records -------------------------------------------------

	docs = append(docs, Document{
		Name: "gst-invoice",
		Kind: Positive,
		Note: "A GSTIN identifies a business, not a person, but it is regulated data and it travels with bank details.",
		Text: fmt.Sprintf(`TAX INVOICE

Supplier    : Anand Enterprises Pvt Ltd
GSTIN       : %s
Place of supply: Maharashtra (27)

Bill to     : Bharat Financial Services Ltd
GSTIN       : %s

Description                    HSN      Qty    Rate      Amount
Managed print services         998313     1   45000.00   45000.00
                                          CGST 9%%        4050.00
                                          SGST 9%%        4050.00
                                          Total         53100.00

Payment by NEFT to
  Account no : %s
  IFSC       : %s

Contact: accounts@acme-retail.in
`, g.GSTIN(), g.GSTIN(), g.Account(), g.IFSC()),
		WantLabel: detection.Restricted,
		WantCounts: map[string]int{
			"gstin": 2, "ifsc": 1, "in_bank_account": 1, "email": 1,
		},
	})

	var upi strings.Builder
	upi.WriteString("UPI SETTLEMENT REPORT — 2026-02-14\nvpa,txn_ref,amount\n")
	const upiRows = 8
	for i := 0; i < upiRows; i++ {
		fmt.Fprintf(&upi, "%s,%s,%d.50\n", g.UPI(), g.digits(12), 100+i*13)
	}
	docs = append(docs, Document{
		Name:       "upi-settlement.csv",
		Kind:       Positive,
		Note:       "VPAs are payment identifiers. The detector must pick them out without swallowing every email address, which is what the PSP handle list is for.",
		Text:       upi.String(),
		WantLabel:  detection.Confidential,
		WantCounts: map[string]int{"upi_vpa": upiRows},
	})

	docs = append(docs, Document{
		Name: "neft-remittance-advice",
		Kind: Positive,
		Note: "A remittance advice prints the IFSC label, because the customer has to type it, and then names the destination without ever writing the word 'account'. The account detector has no checksum to fall back on, so the IFSC beside it is the only thing establishing what those digits are.",
		Text: fmt.Sprintf(`NEFT REMITTANCE ADVICE

Beneficiary    : %s
IFSC code      : %s
Credited to    : %s

Amount         : INR 2,45,000.00
Value date     : 14/02/2026
UTR            : %s

This is a system-generated advice and does not require a signature.
`, g.Name(), g.IFSC(), g.Account(), g.digits(16)),
		WantLabel: detection.Confidential,
		WantCounts: map[string]int{
			"in_bank_account": 1, "ifsc": 1,
			// The sixteen-digit UTR sits four lines away from the IFSC, well
			// outside the corroboration window, and nothing labels it.
		},
	})

	// --- Technical secrets ------------------------------------------------

	docs = append(docs, Document{
		Name: "deploy.env",
		Kind: Positive,
		Note: "Credentials in a dotfile, copied to a USB stick on the way to a client site. Not customer data, and every bit as bad.",
		Text: fmt.Sprintf(`# Production — do not commit
DATABASE_URL=postgres://svc_reports:hunter2@db-prod-01.internal:5432/reports
AWS_REGION=ap-south-1
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI+K7MDENG+bPxRfiCYEXAMPLEKEY
SERVICE_TOKEN=%s
SMTP_HOST=smtp.bharatfin.co.in
ALERT_EMAIL=%s
`, g.AWSKey(), g.JWT(), g.Email()),
		WantLabel: detection.Restricted,
		WantCounts: map[string]int{
			"aws_access_key": 1, "jwt": 1, "email": 1,
			// The secret-key line carries AWS's own documentation placeholder,
			// which no detector claims, and the word EXAMPLE next to it should
			// not drag the access key below the floor.
		},
	})

	docs = append(docs, Document{
		Name: "backup-signing-key.pem",
		Kind: Positive,
		Note: "A private key is unambiguous — there is no context in which finding one is a false positive.",
		Text: `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAx7Vn8Qq2mKpLcTdRfYbN3sGhJwZaEuVrXk9PoTiMlBnCdSgF
qWrYtUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsD
fGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbNmQwErTyUiOpAsDfGhJkLzXcVbN
-----END RSA PRIVATE KEY-----
`,
		WantLabel:  detection.Restricted,
		WantCounts: map[string]int{"private_key": 1},
	})

	var branch strings.Builder
	branch.WriteString("BRANCH ACCOUNT LIST — DORMANT REVIEW\n\n")
	const branchRows = 6
	for i := 0; i < branchRows; i++ {
		fmt.Fprintf(&branch, "%d. %s\n   Account no: %s   IFSC: %s\n   Last transaction: 2024-0%d-1%d\n\n",
			i+1, g.Name(), g.Account(), g.IFSC(), 1+i%9, i%9)
	}
	docs = append(docs, Document{
		Name:      "dormant-accounts-review",
		Kind:      Positive,
		Note:      "Account numbers with an explicit label beside every one of them. If this does not clear the threshold, the account detector never will.",
		Text:      branch.String(),
		WantLabel: detection.Confidential,
		WantCounts: map[string]int{
			"in_bank_account": branchRows, "ifsc": branchRows,
		},
	})

	return docs
}

func negatives(g *gen) []Document {
	var docs []Document

	// --- Machine output ---------------------------------------------------

	var accessLog strings.Builder
	accessLog.WriteString("# nginx access log — app-edge-03\n")
	for i := 0; i < 14; i++ {
		fmt.Fprintf(&accessLog,
			"10.24.%d.%d - - [14/Feb/2026:09:%02d:%02d +0530] \"GET /api/v1/quote?id=%d HTTP/1.1\" 200 %d \"-\" \"okhttp/4.12.0\" rt=0.0%d upstream=%d\n",
			1+i%8, 40+i, i, (i*7)%60, 770000000000+int64(i)*37, 1024+i*211, i%9, 1739503800000+int64(i)*250)
	}
	docs = append(docs, Document{
		Name:      "nginx-access.log",
		Kind:      Negative,
		Note:      "Epoch-millisecond timestamps are thirteen digits and request ids are ten. Both are shaped exactly like the identifiers we hunt for, and a busy endpoint has thousands of these files.",
		Text:      accessLog.String(),
		WantLabel: detection.Internal,
	})

	var metrics strings.Builder
	metrics.WriteString("# HELP pg_stat_database_tup_returned Rows returned\n# TYPE pg_stat_database_tup_returned counter\n")
	for i, db := range []string{"dlp", "reports", "audit", "staging", "archive", "scratch", "metrics", "sessions", "queue", "cache", "search", "warehouse"} {
		fmt.Fprintf(&metrics, "pg_stat_database_tup_returned{datname=\"%s\"} %d\n", db, 918273645000+int64(i)*10007)
		fmt.Fprintf(&metrics, "pg_stat_database_blks_hit{datname=\"%s\"} %d\n", db, 764523891+int64(i)*31)
	}
	docs = append(docs, Document{
		Name:      "postgres-metrics.prom",
		Kind:      Negative,
		Note:      "Twenty-four long counters in one file. The count bump used to lift every one of them over the reporting floor; it is restricted to validated detectors for exactly this reason.",
		Text:      metrics.String(),
		WantLabel: detection.Internal,
	})

	// --- Business documents with no personal data -------------------------

	var orders strings.Builder
	orders.WriteString("FULFILMENT REPORT — WAREHOUSE 04\norder_ref,awb,sku,qty,value\n")
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&orders, "ORD%d,%d,%s,%d,%d.00\n",
			880012340000+int64(i), 7712345600+int64(i)*17,
			fmt.Sprintf("SKU%s%04d", g.letters(5)[:3], 1200+i), 1+i%4, 249+i*50)
	}
	docs = append(docs, Document{
		Name:      "fulfilment-report.csv",
		Kind:      Negative,
		Note:      "Air waybill numbers start with a 7 and are ten digits — indistinguishable from an Indian mobile number by shape alone.",
		Text:      orders.String(),
		WantLabel: detection.Internal,
	})

	var catalogue strings.Builder
	catalogue.WriteString("PRODUCT CATALOGUE — Q1 2026\n\ncode,description,mrp\n")
	for i := 0; i < 10; i++ {
		// Five letters, four digits, a letter: the PAN shape exactly.
		fmt.Fprintf(&catalogue, "%s%04d%s,Steel almirah %d-door,%d\n",
			g.letters(5), 1000+i*7, g.letters(1), 2+i%3, 8990+i*400)
	}
	docs = append(docs, Document{
		Name:      "product-catalogue.csv",
		Kind:      Negative,
		Note:      "Product codes in the AAAAA9999A shape. PAN has no checksum, so structure alone cannot tell these apart — only the absent context can.",
		Text:      catalogue.String(),
		WantLabel: detection.Internal,
	})

	docs = append(docs, Document{
		Name: "imei-inventory.csv",
		Kind: Negative,
		Note: "IMEIs are fifteen digits and Luhn-valid. This is the hardest negative in the corpus: the card detector's validator says yes to every line.",
		Text: `DEVICE INVENTORY — FIELD COLLECTION HANDSETS
asset,imei,model,issued_to_branch
FLD-001,351756051523999,Handheld POS A2,Andheri East
FLD-002,352094081726354,Handheld POS A2,Vashi
FLD-003,353299102334017,Handheld POS A3,Thane West
FLD-004,354112073391885,Handheld POS A3,Borivali
`,
		WantLabel: detection.Internal,
	})

	// --- Developer files --------------------------------------------------

	docs = append(docs, Document{
		Name: "aws-setup-notes.md",
		Kind: Negative,
		Note: "AWS's own documented placeholder key, copied into an internal runbook. Every engineering team has this file, and the word beside the key is what must save us.",
		Text: `# Setting up the reports exporter

Configure the CLI with the credentials from your own IAM user. The AWS
documentation uses this example pair, which is not a live credential:

    aws_access_key_id = AKIAIOSFODNN7EXAMPLE
    aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

Replace both before running anything. The exporter reads them from
~/.aws/credentials; do not put them in the repository.
`,
		WantLabel: detection.Internal,
	})

	docs = append(docs, Document{
		Name: "payment_test.go",
		Kind: Negative,
		Note: "A fixtures file full of checksum-valid numbers, explicitly labelled as test data. DETECTION.md calls this the commonest false positive in every deployment.",
		Text: `package payment

// Test vectors from the card network specifications. These are the published
// sample numbers; they are not issued cards.
var sampleCards = []string{
	"4111111111111111", // sample Visa
	"5500005555555559", // sample Mastercard
	"6521000000000007", // sample RuPay
}

func TestLuhnAcceptsSampleCards(t *testing.T) {
	for _, card := range sampleCards {
		if !LuhnValid(card) {
			t.Errorf("test card %s rejected", card)
		}
	}
}
`,
		WantLabel: detection.Internal,
	})

	docs = append(docs, Document{
		Name: "build-constants.go",
		Kind: Negative,
		Note: "Base32 and hex constants in source. Uppercase alphanumeric runs are the IFSC shape, and a repository has thousands of them.",
		Text: `package build

const (
	// Build provenance, injected at link time.
	CommitSHA  = "4f2a9c1e8b7d0356af914c2e7b8d05a3f1c69e42"
	TreeDigest = "BLAKE0X8F3A21"
	Channel    = "STABLE0RELEASE"
	SigKeyID   = "ARTB0KEY001"
)

var checksums = map[string]string{
	"dssone-agent-amd64.exe": "sha256:9c1e8b7d0356af914c2e7b8d05a3f1c69e424f2a9c1e8b7d0356af914c2e7b8d",
	"dssone-agent-386.exe":   "sha256:0356af914c2e7b8d05a3f1c69e424f2a9c1e8b7d0356af914c2e7b8d05a3f1c6",
}
`,
		WantLabel: detection.Internal,
	})

	docs = append(docs, Document{
		Name: "release-notes.md",
		Kind: Negative,
		Note: "Version numbers, issue references, and dates. Nothing sensitive, and a great deal that a digit-counting matcher finds interesting.",
		Text: `# Release 2.14.0 — 14 February 2026

## Fixed
- #48291 Policy simulation double-counted events across an hour boundary
- #48307 Agent spool refused new events when full instead of rotating
- #48312 Console showed "just now" for future timestamps

## Changed
- Bundle signing moved to per-tenant keys (migration 0006, ~120000 rows)
- Verdict cache raised from 1024 to 4096 entries

Build 20260214093255, artefact 8827301946, signed with key ARTB0KEY001.
`,
		WantLabel: detection.Internal,
	})

	docs = append(docs, Document{
		Name: "sprint-notes.md",
		Kind: Negative,
		Note: "Three colleagues' addresses in a working note. Below the volume threshold on purpose: an internal document that mentions people is not a customer list.",
		Text: `# Sprint 42 planning — notes

Attendees: platform and detection.

Actions
- ` + g.Email() + ` to finish the ring-health query
- ` + g.Email() + ` to review the migration before Thursday
- ` + g.Email() + ` to book the design-partner call

Carry-over: the Windows service wrapper still needs an installer.
Nothing blocking. Next review 21 February.
`,
		WantLabel: detection.Internal,
		// Three addresses really are in the document and finding them is
		// correct. What must not happen is the document being labelled as
		// though it were a customer list.
		WantCounts: map[string]int{"email": 3},
	})

	return docs
}

func boundaries(g *gen) []Document {
	var docs []Document

	// The volume rule promotes contact data to CONFIDENTIAL at five. Both sides
	// of that line are pinned, because the constant is a product decision and a
	// silent change to it would reclassify every address book in the fleet.
	var four, five strings.Builder
	four.WriteString("Distribution list — regional managers\n\n")
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&four, "%s <%s>\n", g.Name(), g.Email())
	}
	docs = append(docs, Document{
		Name:       "contacts-four",
		Kind:       Boundary,
		Note:       "Four addresses: below the volume threshold, so INTERNAL.",
		Text:       four.String(),
		WantLabel:  detection.Internal,
		WantCounts: map[string]int{"email": 4},
	})

	five.WriteString("Distribution list — regional managers\n\n")
	for i := 0; i < 5; i++ {
		fmt.Fprintf(&five, "%s <%s>\n", g.Name(), g.Email())
	}
	docs = append(docs, Document{
		Name:       "contacts-five",
		Kind:       Boundary,
		Note:       "Five addresses: the volume rule fires and the document becomes CONFIDENTIAL.",
		Text:       five.String(),
		WantLabel:  detection.Confidential,
		WantCounts: map[string]int{"email": 5},
	})

	// Overlap resolution. A sixteen-digit card contains a twelve-digit run, and
	// the Aadhaar detector is happy to claim it when the checksum happens to
	// agree. Only one match may survive the span.
	docs = append(docs, Document{
		Name:       "card-not-double-counted",
		Kind:       Boundary,
		Note:       "One span, one match. Double-counting here would inflate an incident's event count, and volume is what drives risk score.",
		Text:       fmt.Sprintf("Payment received on card %s, authorised.\n", g.CardSpaced()),
		WantLabel:  detection.Restricted,
		WantCounts: map[string]int{"payment_card": 1},
	})

	// The negative-context penalty, isolated. A valid Aadhaar with "sample"
	// beside it must not survive; the same number without it must.
	aadhaar := g.Aadhaar()
	docs = append(docs, Document{
		Name:       "aadhaar-marked-sample",
		Kind:       Boundary,
		Note:       "A checksum-valid Aadhaar in a document that calls it a sample. The -0.40 penalty must take it below the floor.",
		Text:       fmt.Sprintf("Form filling guide.\n\nAadhaar number (sample only, do not use): %s\n", aadhaar),
		WantLabel:  detection.Internal,
		WantCounts: map[string]int{},
	})
	docs = append(docs, Document{
		Name:       "aadhaar-unmarked",
		Kind:       Boundary,
		Note:       "The same number without the sample wording. Proves the previous document fails for the reason we think it does.",
		Text:       fmt.Sprintf("Customer record update.\n\nAadhaar number: %s\n", aadhaar),
		WantLabel:  detection.Restricted,
		WantCounts: map[string]int{"aadhaar": 1},
	})

	return docs
}
