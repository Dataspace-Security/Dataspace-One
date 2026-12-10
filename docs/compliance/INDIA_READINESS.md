# India readiness evidence pack (PRD 49)

What DSS One does in the product for an Indian customer's regulatory
obligations, where the evidence is, and what the company (not the product)
still has to do. Product facts below are checked against the code; the
console runs the product-side checks for a workspace at
`GET /api/v1/compliance/india-readiness` (owners, admins, auditors).

This is not legal advice. The obligations named are the ones customers
usually ask about; the customer's counsel decides which apply to them.

## 1. Data localisation

| Control | How it works | Evidence |
|---|---|---|
| Workspace data pinned to a region | The platform operator sets a data-residency pin per workspace (`tenants.data_residency`, 0088). Object storage is routed by the pin (`internal/objstore/residency.go`); a pin naming a region the deployment does not run is refused when it is set, never silently sent to the home region. | `GET /api/v1/compliance/india-readiness` check `data_localisation` (passes for ap-south-1, ap-south-2, asia-south1/2 and the Azure India regions) |
| Package distribution inside India | Distribution regions (0613): each region's object store and the relays at its sites. Devices learn their region only from the signed ops document and fetch there first (`protocol.DistributionSettings`). | check `distribution_in_india`; Settings API `GET /api/v1/distribution/regions` |
| Self-hosted / air-gapped | The private edition runs entirely on the customer's own infrastructure in India. Updates arrive as signed offline bundles (monthly feed and agent update, emergency KEV bundles) carried across the gap; nothing calls out. | `docs/THREAT_MODEL.md` (offline bundle row); `internal/server/airgap` |
| Evidence never leaves the endpoint unmasked | Match evidence is masked on the device and sealed under the deployment key at ingest. | `docs/THREAT_MODEL.md` (evidence store row) |

## 2. CERT-In directions of 28 April 2022 (section 70B(6), IT Act)

| Requirement | What the product does | Evidence |
|---|---|---|
| Report a cyber incident to CERT-In within 6 hours of noticing it | Every incident has a **CERT-In report** export (Incidents > incident > CERT-In report; `GET /api/v1/incidents/{id}/cert-in`, JSON or `?format=text`). It fills the CERT-In reporting form's fields from what was recorded -- organisation, occurrence and noticing times, the 6-hour deadline and hours left, a suggested CERT-In Annexure I category, description, detector symptoms, affected device and OS, the status history as actions taken -- and marks the point-of-contact and other fields the product cannot know as `[TO COMPLETE]`. Each export is audited. | `internal/server/compliance/certin.go`; `api/p2_airgap_test.go` (TestCERTInReportAndIndiaReadiness) |
| Keep logs for 180 days within Indian jurisdiction | The retention check fails when device events or the log lake are kept for less than 180 days (defaults: 400 and 365 days). The audit log is never purged. With an Indian residency pin the logs are stored in India. | check `log_retention_180`; Settings > Data retention |
| Synchronise clocks to NTP (NIC/NPL or traceable) | The server and agents use the host clock. | Company step: configure the hosts' NTP to time.nplindia.org / samay1.nic.in or a source traceable to them, and record it in the deployment runbook. |
| Designate a point of contact for CERT-In | Not a product function. | Company step: name the PoC, send the details to CERT-In in the prescribed format, and keep them in the CERT-In report's contact fields. |

## 3. DPDP Act 2023

Covered by the existing privacy controls (PRD 38): pseudonyms with four-eyes
reveal, monitoring-scope exclusions, hash-only evidence, records of
processing (`GET /api/v1/privacy/records-of-processing`), DSAR handling, and
the breach notification draft on every incident. See
`docs/PRD_GAP_AUDIT.md` "38 Privacy".

## 4. Certification steps for the company (MeitY, STQC, Common Criteria)

These are the company's to run; the product supplies evidence.

1. **MeitY empanelment (cloud service offering).** Needed to sell the SaaS
   edition to government buyers. Host the SaaS edition in a MeitY-empanelled
   data centre in India, pin government workspaces to that region, and apply
   for empanelment with the STQC audit report (step 2).
2. **STQC audit.** Commission an STQC (or STQC-empanelled) security audit of
   the SaaS deployment against the MeitY cloud guidelines. Inputs: this pack,
   `docs/THREAT_MODEL.md`, `SECURITY.md`, the SBOM and provenance from
   the release pipeline, the restore drill evidence and the pen-test report
   (still to commission, PRD 26/31).
3. **Common Criteria (IC3S, India's scheme under STQC).** For on-premise sales
   to defence and critical-sector buyers. Choose the protection profile (no
   DLP PP is published; an ST against EAL2 with the general-purpose OS and
   network device PP elements is the usual path), write the Security Target
   from the threat model, and engage an IC3S-licensed lab. Plan for the
   signed, loaded Windows and macOS enforcement shims first (PRD Part M):
   evaluated configurations should not depend on monitor-only cells.
4. **CERT-In empanelled auditor for customers.** Many regulated customers
   (RBI, SEBI, IRDAI) require an annual audit by a CERT-In empanelled
   auditor; give them this pack and the per-workspace readiness check output.

## 5. What is not covered

- The product does not file anything with CERT-In; a person sends the report.
- The 6-hour clock is computed from when the product opened the incident. If
  the organisation noticed the incident earlier (another tool, a phone call),
  the deadline is earlier than the export shows.
- NTP configuration is not checked by the product.
