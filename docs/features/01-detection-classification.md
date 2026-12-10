# Detection & classification engine

Shared by agent and server (`internal/detection`), compiled into both so the console's
policy simulator produces exactly the verdict the endpoint will produce. Everything else in
this product — policy, risk scoring, compliance evidence — is downstream of what this
pillar decides a piece of content *is*.

## Status

| Status | Items |
| --- | --- |
| Shipped | 13 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### Pattern detectors with checksum validation

NHS numbers, Spanish DNI/NIE (`es_nif`) and Dutch BSN (`nl_bsn`) use the
published check digit and still require the words that name the identifier.
A number with the right shape and a wrong check digit is not a match.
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

Negative-context cancellation searches "the line the match sits on" — bounded to the same
window as positive context (`engine.go`'s `lineAround`) since a fix landed alongside the
structural-detector item below. It used to search from the nearest newline before the match
to the nearest one after with no cap on the distance, so content with no newline nearby —
which for a zero-length, whole-document match (see below) is every binary file — degraded
to "search the entire document." A negative-context word anywhere in a multi-hundred-KB
file, however far from the match, silently zeroed its confidence; live verification of the
macro detector caught this live, on a real file, after its unit tests all passed. Covered by
`TestNegativeContextDoesNotReachAcrossAnUnboundedLine`.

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

### Structural / container detectors
`internal/detection/macro.go`. `macros_present` finds Office Open XML documents
(.docm/.xlsm/.pptm and their template/add-in variants) carrying a VBA macro project, by the
fixed ECMA-376 part name — `word/vbaProject.bin`, `xl/vbaProject.bin`, or
`ppt/vbaProject.bin` — inside the zip container. It is the first detector in this package
that is not a `*pattern`: it judges the whole input as one unit rather than matching a text
span, and reports a hit as a single zero-length match at offset 0, the convention this
package now documents (`Detector`'s doc comment in `types.go`) for any future structural
detector to reuse. Fails closed on anything that is not a well-formed zip. A policy can act
on the result today with zero engine changes — `{"data": {"detector": "macros_present"}}` —
since `DataCondition.Detector` already takes any registered detector ID.

Now that documents are read for their text (below), the detectors see the words while the
macro check keeps reading the file itself through `Options.Container`.

### Text extraction from documents and archives
`internal/extract` reads Word, Excel and PowerPoint (OOXML), OpenDocument and ZIP archives
-- nested documents and archives included, three levels deep -- into text: paragraphs and
spreadsheet rows on their own lines, table cells tab-separated, so record-level EDM still
sees one record per line. Shared strings in a workbook are resolved; headers, footers,
comments and speaker notes are included. Bounded by the inspection budget (a zip bomb stops
at it and is marked truncated) and by a member limit. Encrypted ZIP members and
password-protected Office files cannot be read and are reported as encrypted. Used by the
decision loop (every channel), the discovery scanner (ZIP is no longer skipped) and
`dssonectl scan`. Redaction is not offered for an extracted document: match positions are in
the text, and a plain-text "redaction" would replace the file. Not yet: PDF, OCR of images,
gzip/7z, legacy .doc/.xls, and surfacing "encrypted" as a policy condition.

PDF is read too (`internal/extract/pdf.go`): objects are indexed by scanning (a damaged
xref does not matter), compressed object streams are unpacked, content streams inflated
within the budget, and each page's fonts resolved to their ToUnicode maps so Identity-H
subset fonts -- what every modern producer embeds -- decode to text. A move down the page
is a new line; a move along it is a space only when clearly wider than the text just shown,
so kerning inside a word does not split it. Encrypted PDFs are reported. Checked against
Chrome-printed statements and lab reports: every PAN, card, IFSC, ABHA, UHID and ICD-10
code found. Not yet: form XObjects, OCR of scanned pages.

### Custom detectors (an organisation's own)
Admins define detectors on the Custom detectors page (`/detectors`): a keyword list (whole
words, any case, phrases across any whitespace) or a pattern (RE2), words that usually sit
nearby, whether a match needs them, and a label (CONFIDENTIAL or RESTRICTED) a match raises
content to. "Try it" scans sample text without saving. Stored in `custom_detectors`
(migration 0062, row-level security), validated by building them with the engine, named
`custom_<slug>` in policies (only the workspace's own), carried in the signed bundle as
`CustomDetectors` and merged by the agent with any vendor content pack. They can only add
detection: a built-in cannot be redefined and a tenant detector is capped at structural
confidence. One in use by an enabled policy cannot be deleted.

### Document fingerprinting
Named in DETECTION.md as v2. Real code now, not the "no code" this entry used to say:
`internal/fingerprint` recognises a specific document — or a verbatim excerpt of one,
reformatted or not — by its own content, the case pattern matching cannot reach: a leaked
internal memo with no regulated identifier in it.

Built on `internal/edm`'s own Bloom filter rather than a second one: a document is reduced
to its overlapping word-shingles, and each shingle is indexed the same way EDM indexes a
customer record's field — one salted, hashed membership test. What a scan measures is
containment, not symmetric similarity: the fraction of the *reference* document's own
shingles found in the content being scanned, so a short memo pasted into a long unrelated
email thread still matches, which a Jaccard-style comparison against the whole thread would
not. The same "never hold the document" discipline `internal/server/dataset` applies to a
customer list applies here for the same reason: a reference document handed to this feature
to detect its own leak is frequently as sensitive as the leak itself — a fingerprint is
shingled and discarded server-side, never written to disk or logged, and the stored index is
a Bloom filter and a shingle count, nothing that can be read back into words
(`internal/server/fingerprint`, `internal/server/api/fingerprints.go`, the console's
Fingerprints page).

Wired into both paths that produce a finding: the real-time decision loop
(`internal/agent/decision/fingerprints.go`) and the at-rest discovery scanner
(`internal/agent/discovery/scanner.go`'s own `matchFingerprints`). A bundle carries every
fingerprint the tenant has configured, and any match raises the file's label to Restricted
unconditionally, the same "restricted by definition" reasoning EDM's own dataset match
already applies — matching a known-sensitive document is itself the whole signal, in motion
or already sitting on disk. Match evidence (which document, how many shingles, the
similarity fraction) reaches the console the same way a dataset hit does: on the event
(`protocol.FingerprintHit`, `events.fingerprints`) and, since
`0045_finding_fingerprints.sql`, on the finding too (`discovery_findings.fingerprints`,
the Inventory page's own fingerprint-hit line) — counts only in both places, never the
document itself.

Moved from partial to shipped: the composability gap this entry used to name — "no policy
condition selects a fingerprint by name" — is closed. `DataCondition` (`internal/policy/model.go`)
gained `Fingerprint`/`MinSimilarity`, the fingerprint-shaped counterpart of `Dataset`/`MinRecords`;
`policy.Input` gained a `Fingerprints` map the decision loop fills the same way it already fills
`Datasets`; and `DataCondition.matches` checks it the same way, a fail-open absent-from-the-map
miss for a fingerprint that was deleted or has not reached this device yet. A tenant can now
write "block only if this specific memo leaves via ai_prompt" instead of only ever getting the
unconditional Restricted raise above — the two compose, they do not replace each other, the
same way `Dataset`'s own condition composes with EDM's unconditional raise. `matchFingerprints`
reads the most permissive (lowest) `MinSimilarity` any policy asks of a given fingerprint,
mirroring `lowestMinFields` for datasets, so one scan serves every policy naming it and each
applies its own floor to the result. When this landed the guided policy editor represented
neither `dataset` nor `fingerprint` conditions, and both were reachable only through the
raw-JSON path; the editor's "Exact match" group now holds both (`dataset` with
`min_records`/`min_fields`, `fingerprint` with `min_similarity`), see
[04-policy-enforcement.md](04-policy-enforcement.md)'s "Guided policy editor" entry.

A real latent bug surfaced while wiring this: `policy.Input.CacheFingerprint()` hashes
everything about an evaluation except the content-derived fields, which a decision cache
combines with a hash of the content itself instead — and `TestEveryInputFieldIsClassified`
(`internal/policy/fingerprint_test.go`) fails if a new `Input` field is added without being
placed in one of the two groups. Adding `Fingerprints` without classifying it tripped that
guard immediately; classified alongside `Datasets` as content-derived, the same group it
belongs to for the same reason.

Mutation-tested: `DataCondition.matches`'s new branch, `lowestMinSimilarity`'s threshold
selection (direct unit tests, since the function is unexported), and the decision-loop
level property that a channel-scoped fingerprint condition fires where it should and not
where it should not — each confirmed to fail its own test when reverted. Alongside the
pre-existing coverage: mutation-tested at the algorithm level (exact match, reformatting,
an excerpt buried in unrelated text, a false-positive floor against unrelated content), at
the decision-loop, ingest, and API layers for the real-time path, and at the scanner,
store, and agentapi ingest layers for the at-rest path, but not yet live-verified against a
real agent over mTLS — both upload → bundle-compile → label-raise paths were verified end
to end against a real server and a real Postgres instance instead, including reading the
compiled bundle's own signed payload back to confirm the filter is actually embedded in it.

A long reference also keeps exact hashes of its passages (`internal/fingerprint/passages.go`,
migration `0378_fingerprint_passages.sql`). At most 2,048 passages, each 48 words, spread
across the document so the cap is not only the opening pages. Two of those passages found
in a file raise it to Restricted even when they are far less than half the document. One
passage does not. The similarity fraction is unchanged, so a policy that asks for most of
the document still asks for that. A fingerprint uploaded before this column has no passages
and matches by shingles only. The 8 MB upload and inspection cap is unchanged: text past
it is neither indexed nor read.

### User-applied classification
README.md used to state this plainly as pending, and it was: everything else in this
pillar is detection-derived, a label from what the content matched, never from a person
marking a document "Confidential" regardless of what it contains. First slice, exactly as
this entry used to describe it: `detection.LabelFloor` reads a `<path>.dlplabel` sidecar
file beside the file it labels and reports the label it names, if any of the five built-in
ones (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, HIGHLY_RESTRICTED). Automatic
classification still stops at RESTRICTED. HIGHLY_RESTRICTED is set by a person, a policy,
or a custom detector that names it. A sidecar file, not an extended attribute -- this codebase's only established
cross-platform pattern is a build-tag file per OS behind a shared interface
(`internal/agent/collectors`), never a syscall-level abstraction, and xattr has no Windows
equivalent at all.

Wired into both places a label gets decided: the real-time decision loop
(`internal/agent/decision/loop.go`) raises it after EDM, the same "raise, never lower" rule
EDM's own dataset floor uses, so the corrected label reaches `policy.Evaluate` and an actual
verdict changes, not just what an event reports; and the at-rest scanner
(`internal/agent/discovery/scanner.go`), where the floor is checked *before* the "nothing
interesting" cutoff that would otherwise silently drop an otherwise-ordinary file the floor
was the only reason to report. `protocol.Classification.UserApplied` and
`protocol.Finding.UserApplied` (both additive) say when a label came from the floor rather
than from Matches or Datasets, so an analyst is not shown a Restricted file with nothing
explaining why. Live-verified end to end against a real file, a real sidecar, and a real
policy bundle: raises the label, changes the verdict, and an ordinary file with no sidecar
behaves exactly as it did before this shipped.

There is now one write path: `dssonectl label set <file> <PUBLIC|INTERNAL|CONFIDENTIAL|RESTRICTED>`
(`cmd/dssonectl/label.go`), plus `show` and `clear`. It validates the name against
`detection.ParseLabelName` -- the exact lookup `LabelFloor` itself applies to a sidecar's
contents, exported for this reason rather than duplicated -- refuses to write beside a file
that does not exist, and reads the sidecar back through `LabelFloor` before reporting
success, so a write this command cannot itself read back as the label it just wrote is never
reported as having worked. Live-verified against a real file with the built binary: set,
show, an invalid label name refused before anything is written, clear, and show again after
clearing.

The server now persists and displays `user_applied` rather than dropping it -- the gap this
entry itself used to name. Migration 0040 adds a `user_applied boolean not null default
false` column to both `events` and `discovery_findings`; `ingest.Service` and
`agentapi.handleFindings` copy `protocol.Classification.UserApplied` /
`protocol.Finding.UserApplied` into `store.IncomingEvent`/`IncomingFinding` instead of
letting the field fall on the floor at the ingestion boundary; `ListEvents` and
`ListFindings` select and scan it back out. `UpsertFindings`'s `ON CONFLICT` clause sets
`user_applied = excluded.user_applied` on every rescan, so a file that no longer carries a
sidecar on a later pass has the flag cleared back to false along with everything else --
provenance follows the current scan, not the first one. The console shows it: Events.tsx
prints a small "via label floor" note under a label that came from the floor, and
Inventory.tsx prints the same note under the file path, both with a title tooltip spelling
out what it means, so an analyst sees a Restricted row and knows immediately whether that is
a detector's finding or an operator's own sidecar label -- the "shown with nothing
explaining why" gap this entry described is closed for the two places a label is surfaced.

`dssonectl scan` now applies the same floor `runScan` (`cmd/dssonectl/main.go`) used to bypass: the
same "raise, never lower" check the decision loop and discovery scanner already run
(`res.Label.Rank < floor.Rank`), so the preview tool's output matches what actually happens
on the endpoint for the same file instead of silently pretending the sidecar was not there
-- a document sensitive purely by context, with nothing for any detector to find, used to
scan as INTERNAL even with a RESTRICTED floor set. Both output modes say so: the text path
prints "(via label floor)" next to the label, and `-json` adds a `user_applied` field, the
same name the wire protocol already uses for the identical fact. A floor that does not
outrank detection has no effect either way, the same as everywhere else this rule is
enforced.

There is now a console path too, closing what this entry used to name as the remaining gap: a
new operator command kind, `internal/protocol.CommandKindLabel`, alongside the existing
`CommandKindQuery`, carrying a `LabelPayload{Path, Label}` (empty `Label` means clear, not
set). `internal/agent/commands.go`'s `answerLabel` writes or clears the sidecar through the
same `detection.SetLabelFloor`/`ClearLabelFloor` functions `dssonectl label set`/`clear` now
share rather than duplicate -- `SetLabelFloor` carries over the write-then-read-back check
`dssonectl label set` always did, so a write the agent cannot itself read back as the label it
just wrote is reported as an error, not silently accepted. `handleSetLabelFloor`
(`internal/server/api/commands.go`) dispatches it the same asynchronous way
`handleQueryDevice` already does -- creates the command row, waits up to `queryWaitTimeout`
for an answer, reports "pending" rather than an error if the device is offline -- but answers
the permission question the original gap note raised in the admin direction: admin-only
(`adminOr403`), not open to the same roles as the read-only query, because this changes what
the device's own decision loop and discovery scanner do with the file afterward, the same
"fleet-changing, not read-only" line `RevokeUserSession` and `RetireDevice` already draw
against their own endpoint-facing actions. Inventory.tsx carries the button: a "Set floor…"
select per file row, visible to admins only, next to the path an earlier scan already
reported for that device -- the console's only source for a path, since it has no filesystem
of its own to browse. A device that is offline reports the same "stays queued, answered next
time it checks in" note the live query already uses, not an error. Mutation-tested at the
detection, agent-command, and API layers; `TestEveryDeviceRouteIsAccountedFor`
(`internal/server/api/console_reach_test.go`) now lists `label` among the device routes the
console is expected to reach.

A tenant can now define its own hierarchy, the gap this entry used to name: `tenant_labels`
(migration 0044) stores a name and a rank per custom label, `POST/GET/DELETE /api/v1/labels`
(admin-gated write, open read, `internal/server/api/labels.go`) manage it, and
`policy.Bundle.Labels` carries the whole set down to the agent the same unconditional way
`Fingerprints` already does. A policy condition matches one by name: the
editor lists the workspace's labels beside the built-ins, and the evaluator
compares the name. Automatic classification still does not emit a workspace
label, or HIGHLY_RESTRICTED. `detection.ParseLabelNameIn` and
`LabelFloorIn` check a tenant's custom set ahead of the four built-ins wherever a floor is
read: the real-time decision loop, the discovery scanner, and the remote label-floor command
(`internal/server/api/commands.go`'s `handleSetLabelFloor`, `internal/agent/commands.go`'s
`answerLabel`) all take it. `SetLabelFloor` itself needed a fix along the way: its own
read-back verification called the built-ins-only `LabelFloor`, so writing a valid custom
label was reported as a write failure it was not -- caught by a decision-loop test that
actually calls `SetLabelFloor` with a custom label, where the higher-level API test (which
never reaches a real agent) did not. The console's Inventory.tsx page carries a "Label
hierarchy" admin panel (add/remove, name + rank) and the existing "Set floor…" select is
populated from it alongside the four built-ins.

`dssonectl scan` and `dssonectl label` take `-labels`, a file with one workspace
label and its rank on each line. With that file, a sidecar naming one of those
labels is a floor, the same raise-never-lower rule the agent already applies.
Without the file there is still no bundle to read, so a custom sidecar is not
recognised, the same quiet way a typo is. Automatic classification still does
not emit a workspace label, or HIGHLY_RESTRICTED.

### OCR classification
`[x]` for optional tesseract OCR on the endpoint. `internal/extract/ocr.go`, `pdfimage.go`. When
`tesseract` is installed on the endpoint (found on PATH or where its installers put it),
the agent's content extraction reads text out of images (PNG, JPEG, TIFF, BMP, GIF, WebP)
and out of PDFs with almost no text of their own, by handing tesseract the PDF's page
images (JPEG and JPEG 2000 as they are, CCITT fax wrapped in a TIFF, 8-bit grey or RGB
as PGM/PPM). The text goes to the same detection engine, exact data matching and
fingerprints as any other. Bounded: one tesseract at a time, 2 s for a browser upload and
20 s for a file on disk, images up to 20 MB and ten per PDF, output capped, a minimal
environment and a private temporary file; tesseract needs no network for any of it.
An image over that cap, or cut by the inspection budget, is not read: the event
says "the file was not read" and the image bytes are not scanned in its place.
A disk walk does not OCR images; they stay skipped there. Images are no longer skipped by name when OCR is available. A redaction policy never
rewrites an image as text.

Where tesseract is absent nothing changes, and the agent reports `ocr: unavailable` on
its heartbeat; the console shows it on the device page and as an informational coverage
gap (counted, never alerted on). An agent that predates this reports nothing and shows
nothing. Packaging tesseract with the agent (binaries and language packs) stays the customer's
to install — not bundled today. Tests use a stand-in tesseract; layout accuracy on real
scans is not yet measured. The Outlook add-in's server-side check has no OCR.

### Classification lifecycle: rules, inheritance, review and history
Added December 2026 (PRD 1.4, migration 0491). Classification rules by user, directory group
(department) and process, applied by the agent to files it sees written. With label
inheritance on, a copy of a labelled file (same content hash, wherever it lands) gets the
higher label, and the event says where it came from. Every label is kept in an append-only
history per file and per content hash (a late event cannot roll a label back). Lowering a
label from the console needs a justification and, when the workspace puts label downgrades
behind two-person approval, waits for a second person. Labels set by hand get a review date;
expired ones are flagged for reassessment. Console: Settings › Classification. True file
type (what a file's bytes show, not its name) is a policy condition too; see
[04-policy-enforcement.md](04-policy-enforcement.md).

## Partial

### ML classification
**ML classification**: not started. Needed for unstructured content where regex and
checksums genuinely cannot reach (a contract's liability clause, free-text customer
complaints). Deliberately sequenced last: regex + checksums + EDM reach high precision
far more cheaply.

### Data classification label interop (Microsoft Purview / Google Workspace)
Stay `[~]`. The **mapping table** now exists (`label_vendor_map`, migration
`0396_label_vendor_map.sql`, `GET`/`PUT`/`DELETE /api/v1/labels/vendor-maps`) so a tenant
can bind a Purview or Workspace label id to PUBLIC/INTERNAL/CONFIDENTIAL/RESTRICTED/
HIGHLY_RESTRICTED. Live Graph/Workspace read-write on ingest is not started — mapping
alone is not interop.

## Related pillars

- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the detection engine's confidence model and
  redaction are what the AI redact-and-allow verdict is built on
- [04-policy-enforcement.md](04-policy-enforcement.md) — policy conditions match on what
  this pillar produces (`DataCondition.Detector`, `.Label`, `.Dataset`, `.Fingerprint`)
- [09-compliance-governance.md](09-compliance-governance.md) — compliance probes evidence
  claims against what this pillar actually found, never more than that
