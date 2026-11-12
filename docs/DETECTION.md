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

### c. Exact data matching — built

`internal/edm`. The tenant uploads a crown-jewel table (customer list, employee roster) and
we index salted hashes of each cell value, never the plaintext. This is what turns "might
be PII" into "this is *our* PII", and it is the one thing that answers the two residual
false-positive sources above at the root rather than by tuning.

**We never hold the dataset.** Not on the server, not on the endpoint. The upload is
streamed into a Bloom filter and discarded: it is never written to disk, never buffered
whole, never logged, and there is no column in the schema it could go to. What is stored is
a filter, a row count, and the column names.

**Matching is at record level, not value level.** A single token match is what a Bloom
filter gets wrong and what a shared value looks like — "mumbai" is in the dataset's city
column and in every other document in the building. Two indexed values **on the same line**
is a customer. Line-oriented because that is the shape the data takes:
in an export, a dump, or a statement, one record is one line. Scanning a document as a bag
of tokens would count a name on page one and an account number on page forty as a match,
which is how exact matching gets a reputation for firing on nothing.

**Values must come from the same record.** Alongside each value, the index holds a token
for every pair of values from one row, and a line counts only if its values pair up --
one customer's name beside another customer's PAN does not match. A linked filter runs at a
1% false-positive rate rather than 0.1%, since a false record now needs two value hits and
a pair hit; that is what lets the pair tokens fit. A dataset too wide or too large to link
inside the index limit is built unlinked and the console marks it: it matches any two of its
values on a line, as every index did before. Agents that predate linking ignore the flag and
match the old way against the same filter; datasets uploaded before it stay unlinked until
re-uploaded.

Values are probed as runs of up to four consecutive words, because a field is one value in
the dataset and several words on the page — Indian records carry three- and four-part names
routinely, and probing single words would never match any of them.

Measured at **24 MB/s** on the scan path (`go test -bench . ./internal/edm`), and skipped
entirely when a bundle carries no index, so a tenant who does not use the feature pays
nothing for it.

#### What the salt does and does not protect

Worth stating plainly, because it is easy to paper over. The salt is per tenant and travels
to endpoints inside the signed bundle — matching happens on the endpoint, so the endpoint
must be able to compute the same hashes.

An attacker holding a stolen laptop therefore has both the filter and the salt. They can
test whether a value they have already guessed is a member. For a low-entropy field — a
twelve-digit Aadhaar number is about forty bits — they can enumerate the space offline and
learn which numbers are in the dataset. **No hashing scheme fixes that.** Key stretching
would, at the cost of making matching far too slow to run in the path of user I/O.

What the design does buy: the index cannot be *dumped*. Nothing is learned about which
names, addresses, or account numbers exist without guessing each one, and an attacker who
could do that could have learned the same facts by running the agent. The dataset never
exists in one readable place, on a server or on a device. Against the threat that actually
keeps a bank's CISO awake — a leaked database backup, a stolen replica — the filter is
inert.

### d. Structural / container detectors (v1)

Not every detector matches a text span. `macros_present` (`internal/detection/macro.go`)
judges an entire input as one unit — it opens the input as a zip container and checks for a
fixed, well-known part name (`word/vbaProject.bin`, `xl/vbaProject.bin`,
`ppt/vbaProject.bin` — the VBA project ECMA-376 requires a macro-enabled OOXML document to
carry) — and reports a hit as a single match at **offset 0, length 0**, the convention this
package uses for "the whole document, not a span within it." `Find` fails closed, silently,
on anything that is not a well-formed zip: not an OOXML document at all (the overwhelming
common case, since this detector runs on every file the agent inspects), or truncated past
`Options.MaxBytes` — a zip's central directory lives at the end of the file, so a
macro-enabled document past the 8 MiB scan cap is invisible to this detector.

Text extraction now exists for Office Open XML (.docx/.xlsx/.pptx), OpenDocument and ZIP
archives (`internal/extract`, wired into the decision loop, the discovery scanner and
`dssonectl scan`): the pattern detectors, EDM and fingerprints see the extracted text, rows on
their own lines and cells tab-separated. A structural detector still needs the file itself,
so `Options.Container` carries the original bytes to any detector marked as reading the
container (`containerReader`); the macro check is the first. PDF, OCR, gzip/7z and legacy
binary Office formats are not extracted yet; those are still scanned as raw bytes.

A structural match's offset-0/length-0 span still passes through the same context scoring
and overlap resolution every pattern match does (§3), and both degrade harmlessly against
it — with one caveat a real bug exposed during this detector's live verification. The
"positive context" window (`scoreContext`) is explicitly bounded to `Options.ContextWindow`
bytes either side and always was. The "negative context" line lookup (`lineAround`) was not:
it searched from the nearest newline before the match to the nearest one after with no cap
on the distance, so a document with no newline anywhere near the match — every binary file,
zip containers included — degraded that search to "the entire document." A negative-context
word (`internal/detection/engine.go`'s `negativeContext` list — "test", "fake", "sample", …)
appearing *anywhere* in an otherwise unrelated part of the zip, at any distance, silently
zeroed the match's confidence below the reporting threshold. Fixed by bounding `lineAround`
to the same window as positive context; see `TestNegativeContextDoesNotReachAcrossAnUnboundedLine`
and `TestScanReportsAMacroDocumentDespiteANegativeContextWordInAnotherPart`.

Any future structural detector should keep the offset-0/length-0 convention rather than
inventing another one — it is what both scoring passes are now written to handle correctly.

### e. Fingerprinting — built (v1 scope)

`internal/fingerprint`. Built on `internal/edm`'s own Bloom filter rather than a second one:
a reference document is reduced to its overlapping word-shingles, and each shingle is
indexed the same way EDM indexes a customer record's field — a salted, hashed membership
test. Handles the "copied three paragraphs of the contract" case by design: a scan measures
containment, the fraction of the *reference* document's own shingles found in the content
being scanned, not symmetric similarity — so a short excerpt pasted into a much longer,
unrelated document still matches, which comparing the two documents' overall similarity
would not. Reformatting (whitespace, line breaks, case) does not defeat it, because both
sides go through the same normalisation EDM's own token matching uses.

**We never hold the document**, the same claim section c makes for a dataset and for the
same reason: a reference document handed to this feature to detect its own leak is
frequently as sensitive as the leak itself. The upload is shingled and discarded
server-side; what is stored is a filter, a shingle count, and nothing that can be read back
into words.

Wired into the real-time decision loop only, not the at-rest discovery scanner — a file
already on disk when a fingerprint is uploaded is not retroactively found, only a future
write or copy of it is. A match raises the file's label to Restricted unconditionally, the
same "restricted by definition" rule section c's own dataset match already applies; there is
no policy condition yet that names a fingerprint the way `Condition.Data` names a dataset.
See [01-detection-classification.md](features/01-detection-classification.md)'s own entry
for the full status.

### f. Optical / ML (v3+)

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
    "example","dummy", "0000") ............ −0.40, and cancels the positive term
  file in a known test/fixture path ....... −0.30
  count ≥ 10 of the same type in one file . +0.10  (validated detectors only)

Gates applied before the threshold, not through it:
  requireEvidence .. a match with nothing going for it but its shape is dropped
                     outright, for detectors whose shape is common in ordinary
                     files (pan, ifsc, in_bank_account, in_mobile). Evidence is
                     a context term, a corroborating match, or the match's own
                     text.
  corroboratedBy ... a match from a named detector within the context window
                     counts as evidence, +0.20 (email → in_mobile,
                     ifsc → in_bank_account)
  minCluster ....... an unevidenced match needs N of its kind in the document,
                     for validators weak enough to be satisfied by chance
                     (aadhaar: Verhoeff accepts 1 in 10 random 12-digit strings)
```

Scoring runs in two rounds, because corroboration cannot be known while a single
detector is being scored. Round one judges every detector on its own evidence. Round two
reinstates matches that only lacked corroboration, using **round-one survivors** as the
corroborators — a match already judged not real cannot be evidence that something else is,
and resolving it this way means the outcome does not depend on the order `builtins()`
happens to list detectors in.

Pairings are one-directional and each is a claim that has to hold in the direction it is
written. An address beside a ten-digit number says the number is a phone; a phone number
beside an address says nothing new about the address, so `email` does not inherit
`in_mobile`'s requirement by the back door.

Most of those rules exist because the corpus measured what happens without them; each is
covered by a regression test in `internal/detection/engine_test.go`.

- **Context terms match whole words.** `strings.Contains` found "test" inside "contest",
  "latest", "greatest", and "self-attested" — which appears on virtually every Indian KYC
  document — and silently dropped real matches within fifty characters. A false negative
  caused by an unrelated English word is the worst defect this engine can have, because
  nothing reports it.
- **Negative context is scoped to the match's own line**, while positive context still
  reaches across the full window (a column heading or a field label sits on the line
  above). When the negative window reached across lines too, a documented placeholder in a
  README suppressed the real credential two lines below it.
- **A negative term cancels the positive one** rather than netting off against it. A key
  labelled both "aws access key" and "example" is an example; the marker is the more
  specific statement.
- **The count bump applies only to validated detectors.** "A list of them, not a mention"
  holds for a column of Verhoeff-valid Aadhaar numbers and collapses for a column of
  unvalidated ones — a hundred thirteen-digit numbers is a log file. This was the single
  largest source of false positives in the corpus.
- **A shape that is common in ordinary files is not evidence on its own.** Ten digits
  beginning 6-9 is an Indian mobile number, an air waybill, an order reference, and a
  Prometheus counter. What separates them is the company the number keeps — an address on
  the same CSV row, an IFSC on the line above an account number — which is what
  `corroboratedBy` measures. This took `in_mobile` from 63% precision to 100%.
- **A country code counts only when it is written as one.** `+91 98765 43210` is
  unambiguous; twelve bare digits that happen to begin 91 is a metrics counter. The
  distinction was not available at first because a leading `\b` in the pattern could never
  match in front of a `+`, so the country code was matched and then thrown away — the one
  part of the number that proves what it is.

**Target: fewer than 1 false positive per endpoint per week in blocking mode.** This is a
release gate, not an aspiration. Above that rate, admins turn off enforcement and the
product becomes shelfware.

### Measured

`make accuracy`, against the labelled corpus in `internal/detection/corpus`. Twenty-six
documents: eleven sensitive, ten ordinary files that look sensitive to a naive matcher,
five sitting on a threshold the engine defines.

```text
Classification accuracy   100%   (26/26 documents)
Ordinary files that alert   0%   (0/10 negative documents)
Sensitive files missed      0    of 11
Match precision            98%   ·  recall 100%
```

The unit that matters is **documents, not matches**: policies key on labels, so a file
that stays INTERNAL costs nobody anything however many spurious matches the engine noticed
inside it. Match precision is reported because it is the leading indicator — it degrades
before the label does.

Three false positives remain in the whole corpus, and neither is a bug to be fixed:

| Detector | Precision | Why |
| --- | --- | --- |
| `aadhaar` | 89% | Verhoeff accepts one twelve-digit string in ten. `minCluster` kills isolated lucky hits; a file with a dozen transaction references will still yield one or two. Policies that matter should pair Aadhaar with a `min_count` or a co-occurring identifier. |
| `email` | 98% | A password in a connection URL (`user:pass@host.internal`) is shaped exactly like an address. |

Every other detector measures 100% precision and 100% recall on this corpus, which is a
statement about the corpus as much as about the engine — twenty-six documents is enough to
catch a regression and nowhere near enough to establish a rate. The number that matters for
the release gate is the one measured on a real fleet.

**Known gap.** A mobile-only list — an SMS campaign export with no addresses, no column
heading near the rows, and no country codes — now produces no `in_mobile` matches at all,
where before it produced matches that no policy acted on anyway. Nothing in the digits
distinguishes that file from a warehouse report; the remedy is a tenant rule keyed on the
path or a custom detector, not a default that relabels every numeric column in the fleet.

The corpus contains no real identifiers. Every one is generated from a fixed seed and built
to satisfy the validator it exercises; see the package comment for why that is both
necessary and acceptable.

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

## 5. Updating detection without a release

The detector set in a running deployment is whatever was compiled into the binary. For the
private edition that is a problem: an air-gapped bank keeps a version for a year, while the
data behind detection keeps moving. A **content pack** (`internal/detection/content`) carries
the data-only half as a vendor-signed file.

The split between data and code is the substance of this section, and it is not a matter of
convenience:

| Data — may arrive in a pack | Code — needs a release |
| --- | --- |
| Context terms added to a detector | Validators: Verhoeff, Luhn, GSTIN, IFSC |
| Lookup-table entries (`upi_handles`) | Tokenisers and entropy analysis |
| New **structural** detectors: regex, terms, knobs | `evident` and `redact` functions |
| `base`, `require_evidence`, `min_cluster` | Anything needing a new check digit |

A validator is an algorithm. Shipping an algorithm as data is a plugin system — a much
larger decision, with a much larger blast radius, than adding a term to a list.

Three constraints on what a pack may express, each for a reason this document has already
argued elsewhere:

- **A pattern cannot claim more than `ConfStructural` (0.50).** §3 sets base confidence by
  how strong the validator is; a detector with no validator has nothing to justify a
  checksum-grade score. Without this rule a content update could promote guesses into
  blocked transfers on a fleet running in enforce mode.
- **A pattern must name a redaction strategy**, from a fixed set. This product retains
  masked evidence of what it found; a detector that did not say how to mask would retain
  the match in full.
- **A pattern may not match the empty string**, which would produce matches without bound
  on every file on every endpoint.

A regex arriving as data would be reckless on a backtracking engine. Go's `regexp` is RE2 —
linear in the input, no backtracking — so `(a+)+$` is harmless here, and there is a test
recording that the engine is the reason rather than an oversight.

Packs are additive by construction: an `Extension` can add terms, table entries and
detectors, and has no way to remove or weaken one. The most damaging pack imaginable is
therefore one that adds a noisy detector, which `dssonectl accuracy -content` will show against
the labelled corpus before anybody ships it.

The pack travels to endpoints inside the signed policy bundle and the **agent verifies the
vendor signature itself**, against a key compiled into the agent. A content pack is an
instruction about what to look for, so a forged one is an instruction to stop looking, and a
missing detector is far less visible than a permissive policy. A pack that fails any check
leaves the endpoint on its built-in detectors, which are complete on their own.
