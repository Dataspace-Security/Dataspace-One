# Detection & classification engine

Shared by agent and server (`internal/detection`), compiled into both so the console's
policy simulator produces exactly the verdict the endpoint will produce. Everything else in
this product — policy, risk scoring, compliance evidence — is downstream of what this
pillar decides a piece of content *is*.

## Status

| Status | Items |
| --- | --- |
| Shipped | 6 |
| Partial | 2 |
| Not started | 2 |

## Shipped

### Pattern detectors with checksum validation
`internal/detection/detectors.go`. Aadhaar (Verhoeff check digit), PAN, GSTIN, IFSC, UPI
VPA, payment cards (Luhn), AWS access keys, JWTs, private keys. Each carries a `redact`
function that produces the masked form retained as evidence — `maskAllButLast(n)` for most,
keeping only enough trailing characters for a human to correlate an alert with a record
they already hold.

### Confidence model
Documented in [docs/DETECTION.md](../DETECTION.md), section 3. Base confidence by validator
strength (cryptographic/checksum 0.75, structural-only 0.50, keyword-only 0.30), adjusted by
context terms, negative-context cancellation ("sample", "test", "0000"), fixture-path
suppression, and cluster corroboration for validators weak enough to be satisfied by
chance. Gates (`requireEvidence`, `corroboratedBy`, `minCluster`) are applied before the
threshold, not through it — a match with nothing going for it but its shape is dropped
outright for detectors whose shape is common in ordinary files.

### Labelled accuracy corpus as a release gate
`internal/detection/corpus`, `make accuracy`. 26 documents (11 positive, 10 negative)
written to look like what sits on a bank endpoint. Currently: 98.2% precision, 100% recall.
Wired into CI (`.github/workflows/ci.yml`, the `accuracy` job) so a detector regression
shows in the build log, not just in a report nobody reads until an incident.

### Exact data matching (EDM)
`internal/edm`. The tenant's own records, salted and indexed, never stored raw. Answers "is
this one of ours" rather than "does this look like an identifier" — the only way to match
fields no pattern describes: customer names, internal account numbers, policy numbers.

### Signed, updatable detector content packs
`internal/agent/decision/content.go`, `internal/detection/content`. New detection without a
release: a content pack is verified against a vendor public key on the endpoint the same
way a policy bundle is verified against the tenant's signing key. A rejected pack falls back
to the built-in detector set rather than failing closed.

### Base confidence cap for pack-supplied patterns
A content pack cannot claim a higher base confidence than the built-in detector set allows,
so a compromised or malformed pack cannot manufacture false certainty.

## Partial

### Document fingerprinting
Named in DETECTION.md as v2. No code. Detects a specific file or its excerpts even after
reformatting — the case pattern matching cannot reach: a leaked internal memo with no
regulated identifier in it, recognised by its actual content rather than its shape.

### OCR / ML classification
Named as v3+. No code. Needed for scanned documents, photos of screens, and unstructured
content where regex and checksums genuinely cannot reach (a contract's liability clause,
free-text customer complaints). Deliberately sequenced last: regex + checksums + EDM reach
high precision far more cheaply, and ML is worth building once those are saturated, not
before.

## Not started

### Data classification label interop (Microsoft Purview / Google Workspace)
Read and write the labels a customer already has instead of inventing a parallel taxonomy.
Needs: a mapping table between this product's label ranks (Public/Internal/
Confidential/Restricted) and each vendor's label IDs, and API integration to both read an
existing label on ingest and write one back when this product's own detection raises the
classification.

### User-applied classification
Everything today is detection-derived — a label comes from what the content matched, never
from a person marking a document "Confidential" regardless of what it contains.
README.md already states this plainly ("explicit file labels pending"). Needed for the case
detection cannot reach: a strategy memo with no regulated identifier in it that is
sensitive purely by context. First slice: a file-system extended attribute or a sidecar the
agent reads and treats as a label floor, independent of what the detection engine found.

## Related pillars

- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the detection engine's confidence model and
  redaction are what the AI redact-and-allow verdict is built on
- [04-policy-enforcement.md](04-policy-enforcement.md) — policy conditions match on what
  this pillar produces (`DataCondition.Detector`, `.Label`, `.Dataset`)
- [09-compliance-governance.md](09-compliance-governance.md) — compliance probes evidence
  claims against what this pillar actually found, never more than that
