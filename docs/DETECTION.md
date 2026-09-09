# Detection and classification engine

`internal/detection` is compiled into the agent, the discovery scanner, and the policy
test harness. One implementation, so a rule that fires in a policy simulation fires
identically on the endpoint.

## 1. Pipeline

```text
Input (file | clipboard | HTTP body | print job | mail body)
   │
   ▼
┌──────────────┐  reject binaries we can't read, files over the size cap,
│ Gate         │  paths on the allowlist, hashes on the known-clean list
└──────┬───────┘
       ▼
┌──────────────┐  sniff real type from magic bytes — NOT the extension
│ Type detect  │  (renaming secrets.xlsx to notes.jpg is the oldest trick there is)
└──────┬───────┘
       ▼
┌──────────────┐  extract UTF-8 text: plain, PDF, OOXML, ODF, CSV, source,
│ Extract      │  archives (bounded recursion), email (MIME walk)
└──────┬───────┘
       ▼
┌──────────────┐  run all enabled detectors over the text in a single pass
│ Detect       │  → []Match{Type, Offset, Length, Confidence, Redacted}
└──────┬───────┘
       ▼
┌──────────────┐  aggregate matches → counts, densities, co-occurrence
│ Aggregate    │
└──────┬───────┘
       ▼
┌──────────────┐  resolve to exactly one label: PUBLIC | INTERNAL |
│ Classify     │  CONFIDENTIAL | RESTRICTED (+ tenant custom labels)
└──────┬───────┘
       ▼
Result{Label, Matches, Confidence, ContentHash, FuzzyHash}
```

**Detection order matters for cost.** Gate and type-detect are microseconds; extraction
dominates. Never extract a file we're going to allowlist anyway.

## 2. Detector kinds

### a. Pattern detectors (v1)

Regex is necessary and insufficient. A bare regex for a 12-digit number matches every
invoice number in the company. Every pattern detector therefore has three parts:

1. **Candidate regex** — cheap, over-matches on purpose
2. **Validator** — checksum or structural rule that kills most false positives
3. **Context scorer** — nearby keywords raise confidence, negative keywords lower it

```text
"1234 5678 9012"  ──► candidate: Aadhaar-shaped
                  ──► validator: Verhoeff checksum ──► FAIL ──► discarded
"2234 5678 9012"  ──► candidate: Aadhaar-shaped
                  ──► validator: Verhoeff ──► PASS ──► confidence 0.75
                  ──► context: "aadhaar" within 50 chars ──► confidence 0.95
```

The Indian identifier set is the differentiator and must be *right*, not approximate:

| Detector | Candidate | Validator | Notes |
| --- | --- | --- | --- |
| Aadhaar | 12 digits, optional spaces/hyphens in 4-4-4 | **Verhoeff** checksum; first digit ≠ 0,1 | Highest-value detector in the Indian market. UIDAI prohibits storing full numbers, so redaction is mandatory, not optional. |
| PAN | `[A-Z]{5}[0-9]{4}[A-Z]` | 4th char ∈ holder-type set, 5th char = surname initial | No checksum exists; rely on structure + context |
| GSTIN | 15 chars | state code 01–38 valid, char 13 = entity no., **mod-36 checksum** | |
| IFSC | `[A-Z]{4}0[A-Z0-9]{6}` | 5th char must be `0` | Bank code list lookup optional |
| Indian bank account | 9–18 digits | context-only (no universal checksum) | Low precision alone; requires co-occurring IFSC or keyword |
| UPI VPA | `local@handle` | handle ∈ known PSP handle list | |
| Payment card | 13–19 digits | **Luhn** + IIN range | PCI DSS scope trigger |
| Passport (IN) | `[A-PR-WY][0-9]{7}` | structural | |
| Voter ID (EPIC) | `[A-Z]{3}[0-9]{7}` | structural | |
| Driving licence (IN) | state code + RTO + year + serial | state code valid | Format varies by state; keep per-state table |

Plus the international/technical set: email, phone (E.164 + Indian mobile), IBAN (mod-97),
SSN, AWS/GCP/Azure keys, private keys (PEM headers), JWTs, high-entropy strings near
assignment to a secret-looking identifier, database connection strings.

### b. Keyword and dictionary detectors (v1)

Weighted term lists with proximity rules. Cheap, and how customers express domain
knowledge ("any document containing both `salary` and an employee ID").

### c. Exact data matching (v2)

Customer uploads the crown-jewel table (customer list, employee roster). We index salted
hashes of individual cell values — never the plaintext — and match against them. This is
what turns "might be PII" into "this is *our* PII", and it is the single biggest precision
win available. Prioritise it over ML.

### d. Fingerprinting (v2)

Rolling-hash chunk fingerprints of registered documents, so derivative and partial copies
match. Handles the "copied three paragraphs of the contract" case.

### e. Optical / ML (v3+)

OCR for screenshots and scans; a small classifier for document-type inference. Both are
opt-in, both run locally, neither is on the critical path for a v1 sale.

## 3. Confidence and the false-positive budget

Every match carries confidence in [0,1]. Policies specify a minimum confidence and a
minimum match count, and both default to values tuned to be *quiet*.

```text
Base confidence by validator strength:
  cryptographic/checksum validated ........ 0.75
  structural validation only .............. 0.50
  keyword only ............................ 0.30

Adjustments:
  positive context term within 50 chars ... +0.20
  detector's own label in the field name .. +0.15
  negative context term ("sample","test",
    "example","dummy", "0000") ............ −0.40
  file in a known test/fixture path ....... −0.30
  count ≥ 10 of the same type in one file . +0.10  (a list of them, not a mention)
```

**Target: fewer than 1 false positive per endpoint per week in blocking mode.** This is a
release gate, not an aspiration. Above that rate, admins turn off enforcement and the
product becomes shelfware. Measure it against a labelled corpus before every release.

## 4. Classification

Label resolution is deterministic and takes the **highest** applicable label:

1. Explicit label already on the file (extended attribute, OOXML custom property, MIP
   label if present) — respected unless the tenant disables trust-on-label
2. Tenant rules (path, owner, source system)
3. Detection-derived: e.g. ≥ 1 validated Aadhaar/PAN/card ⇒ `RESTRICTED`;
   ≥ 5 emails + names ⇒ `CONFIDENTIAL`
4. Default: `INTERNAL`

Labels are tenant-defined; the four above are seeded defaults. The evaluator only cares
about a label's **rank**, so custom hierarchies work without code changes.
