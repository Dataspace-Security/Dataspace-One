# Enterprise readiness: what a bank or a hospital would find

Written 2026-10-13 from a read of the code, not the plan. Every "no" below was
searched for; the file references are in the inventory this was built from. The
point of this page is to say plainly where the product stands against what an
enterprise security team buys a DLP for, industry by industry, and what to build
first.

## What a buyer evaluates a DLP on

A CISO at a bank or a hospital runs roughly the same evaluation:

1. **Does it see the data where it actually lives?** Inside Word, Excel, PDF, ZIP
   and scanned images -- not only plain text.
2. **Does it know my data?** Built-in identifiers for my industry and country,
   my own records (EDM), my own documents (fingerprints), and my own keywords.
3. **Does it cover the ways data leaves?** Email, web/cloud upload, cloud sync,
   USB, print, clipboard, AI tools, messaging -- and on every OS my staff use.
4. **Can it stop it, not just log it?** Block, warn, justify, approve -- with
   the user told why, and still enforced offline.
5. **Can it survive my users?** Tamper and uninstall protection, signed
   binaries, silent mass deployment (Intune/Jamf), self-update.
6. **Can I prove it to my regulator?** Framework mappings (RBI, HIPAA, PCI,
   DPDP), a tamper-evident audit trail, evidence handling, retention.
7. **Does it fit my estate?** SSO/SAML/SCIM, SIEM (Splunk/Sentinel),
   ticketing (ServiceNow/Jira), data residency, on-prem/private option.
8. **Will it run at my scale without hurting endpoints?** Proven numbers.

## Where we are, by that list

| # | Area | Today | Verdict |
|---|---|---|---|
| 1 | Content inspection | Word, Excel, PowerPoint, OpenDocument, PDF (Unicode-mapped subset fonts, compressed object streams) and ZIP (nested, bounded) are read for their text on every channel and at rest; checked against real Chrome-printed statements and lab reports. Encrypted files are recognised but not yet a policy condition. No OCR of scanned images yet. 8 MiB cap. | Documents **closed**; OCR of scans still a gap. |
| 2 | Built-in detectors | 31. India: Aadhaar (Verhoeff), PAN, GSTIN (checksum), IFSC, bank account, UPI, mobile, passport, voter ID, driving licence (state code). Banking: card (Luhn), IBAN (mod-97), SWIFT/BIC, MICR. Healthcare: ABHA, MRN/UHID, ICD-10 diagnosis codes, US NPI (checksum), DEA (check digit). US SSN. Secrets: AWS, GitHub, Google, Slack, Stripe, Azure storage, DB connection strings with passwords, private keys, JWT. Macro detection. Column headers count as context for a whole column. | Broad and precise; checked against real Excel files. Gaps: EU national IDs, NHS number, drug/lab vocabulary. |
| 2 | Custom data | EDM (record-level, salted Bloom filter), document fingerprinting, and **custom detectors**: admins define keyword lists or patterns (with context words and a label) on a console page, try them on sample text, and use them in policies; they ship in the signed bundle. | Closed. Checked end to end: a term-sheet PDF naming a deal code name was blocked by the organisation's own detector. |
| 3 | Channels | Browser upload and paste, 14 AI assistants (prompts), USB/file/print/clipboard/share collectors on Windows. No email, cloud sync, Bluetooth, screenshot, messaging apps, git. macOS/Linux collectors are development aids. | Browser and AI coverage is ahead of many incumbents; **email and cloud sync are expected by every buyer.** |
| 4 | Enforcement | **Blocking works only in the browser** (block, warn, justify, remote approve, redact, macro sanitize). USB/file/print/clipboard are monitor-only until the Windows minifilter driver exists. The `quarantine` verdict blocks the operation and keeps no copy of the file; `encrypt` is block-only for now (the endpoint cannot encrypt yet). End-user messages only in the browser. | **Blocking gap** for "stop USB copies" -- the first ask of a bank. |
| 5 | Agent hardening | No tamper or uninstall protection, no self-update, unsigned binary, MSI built but never installed, agent never run on real Windows. | **Blocking gap** for any production rollout. |
| 6 | Compliance | DPDP, RBI CSF, CERT-In, ISO 27001, PCI DSS v4, GDPR, CCPA, LGPD, HIPAA (safeguards subset) -- each mapped to live probes, not checkboxes. SHA-256 hash-chained audit log. Evidence is masked values only, and every view is audited. | Strong for India BFSI and now healthcare. **No SOC 2, SEBI, IRDAI.** |
| 7 | Integration | OIDC SSO, email codes, **SCIM 2.0 user provisioning** (Okta, Entra ID), 4 fixed roles, scoped API keys, CEF/syslog, signed-webhook and **Splunk HEC** SIEM, webhook ticketing, Slack/Teams/PagerDuty notifications. | No SAML, SCIM groups, custom roles, native Sentinel/ServiceNow/Jira, no Purview labels. |
| 8 | Scale | Sandbox benchmarks only (~4k events/s ingest, in process). No pilot yet; the measurement kit and a local sandbox run are in `pilot/`, the targets in `docs/SLO.md`. | Needs a measured pilot before any enterprise claim. |

What is genuinely strong and should be kept as the selling point: detection
precision (checksums, context, test-data penalty, corroboration), record-level
EDM, AI-prompt coverage with redaction and remote approval, staged policy
rollout with health gates and a kill switch, compliance as live evidence rather
than a questionnaire, and India-first data residency and identifiers.

## By industry

**Banking / NBFC / fintech (RBI, PCI DSS, DPDP).** Detectors cover the core
(card with Luhn, Aadhaar, PAN, IFSC, account, UPI) and the RBI and PCI mappings
exist. Missing for a bank: blocking on USB and print, email channel, statements
and KYC packs inside PDF/XLSX/ZIP, SWIFT/BIC, IBAN, MICR, passport, voter ID,
driving licence, CVV/expiry as their own signals, SEBI/IRDAI frameworks for
broking and insurance.

**Healthcare / hospitals / pharma (HIPAA, DPDP, ABDM).** ABHA numbers, medical
record numbers (MRN/UHID), ICD-10 diagnosis codes, and US NPI and DEA numbers
are detected; a record number together with a diagnosis is labelled
RESTRICTED as protected health information, and the HIPAA Security and
Breach Notification safeguards are mapped to live evidence in the Compliance
Center. Still missing: drug and lab vocabulary and procedure codes. Patient data mostly lives in PDF discharge summaries, lab
reports and scanned forms, so text extraction and OCR matter even more here
than in banking.

**IT / SaaS / product companies.** Source code and secrets are the asset.
Today: AWS keys, PEM keys, JWT. Missing: GitHub/GitLab tokens, GCP and Azure
keys, database connection strings, high-entropy secrets, source-code
recognition, git push.

**Insurance, government, retail.** Share the banking and identity gaps;
government adds on-prem/air-gapped deployment (available: private edition and
air-gap bundle) and passport/voter ID/driving licence.

## What to build first

Ordered by how many buyers each unblocks, and whether it can be done without
outside dependencies:

1. **Text extraction for Office files, ZIP and PDF** -- every industry; pure
   software. Without it the strongest detectors never see the data.
2. **Industry detector packs** -- healthcare (ABHA, MRN with context, ICD-10
   with context), banking (IBAN mod-97, SWIFT/BIC, MICR), identity (passport,
   voter ID, driving licence), secrets (GitHub, GCP, Azure, connection strings);
   plus a HIPAA framework mapping.
3. ~~Tenant keyword and pattern detectors from the console.~~ Done.
4. **A real Windows run of the agent** -- needs a Windows machine where
   monitoring is acceptable; it is the gate for everything on the endpoint.
5. **Minifilter driver, signing, tamper protection, self-update, MDM
   packages** -- needs an EV code-signing certificate and Microsoft driver
   signing; procurement first, then engineering.
6. **Email and cloud-sync channels**, then SAML and native ticketing.
   ~~Splunk HEC~~ and ~~SCIM 2.0 user provisioning~~ are done.
