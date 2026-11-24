# Trust page data

The public trust page (`/public/trust` on the server, `/trust` in the console, JSON at
`GET /api/v1/trust`) is rendered from the three files in this directory. They are embedded
in the server binary, so a change is an edit, a review and a deploy. No code.

`internal/server/trust` refuses to load anything it cannot vouch for, and
`go test ./internal/server/trust/` runs the same checks on these files, so a bad edit fails
CI rather than the page.

## `trust.json`

| Field | What to put there |
| --- | --- |
| `updated_at` | The date you last reviewed this file. |
| `contact.security_email` | Where reviewers send questions and reports. Empty hides the line. |
| `contact.disclosure_url` | The vulnerability disclosure policy, once published. |
| `hosting` | The hosting statement. The region itself is not here: the page prints the deployment's `-region` flag, so it cannot drift from where the deployment actually runs. |
| `compliance_mapping` | A summary, and `url` to a published copy of the full DPDP/RBI mapping once one exists. The framework and control counts on the page come from `internal/server/compliance`, not from this file. |
| `documents` | The DPA and the security whitepaper. An empty `url` shows "not published yet". |
| `never_collect` | What the product does not collect. Every item needs a `source` a reviewer can check. Remove an item the moment it stops being true. |
| `certifications` | One entry per certification or assessment. `status` is one of `not_started`, `audit_window_not_opened`, `in_progress`, `complete`; the page's wording for each is fixed in code. `complete` needs an `evidence_url`. Update `as_of` whenever you confirm a status. |

## `subprocessors.json`

Third parties that process customer data for the hosted service. Bump `reviewed` whenever
you check the list. An entry with `"draft": true` stays out of the public page: use it for
one you have not confirmed yet. Tell customers before adding a sub-processor if your DPA
promises notice.

## `advisories.json`: the security bulletin

Append-only. Each advisory's permanent address is `/public/trust/advisories/<id>`, and
people will link to it.

- Add new advisories **at the end**. Ids are `DSSONE-SA-<year>-<nnn>` and must increase down
  the file, as must `published`; the loader refuses anything else.
- Never delete an entry. To retract one, set `"withdrawn": true` and a `withdrawn_reason`;
  it stays at its address.
- To correct one, edit it and set `updated`. Keep `published` as it was.
- `severity` is one of `critical`, `high`, `medium`, `low`, `informational`.

Example:

```json
{
  "id": "DSSONE-SA-2027-001",
  "title": "Console session not ended after password reset",
  "published": "2027-01-15",
  "updated": "",
  "severity": "medium",
  "cves": [],
  "affected": "Console, releases before 2027.01.2",
  "fixed_in": "2027.01.2 (hosted service updated 2027-01-14)",
  "summary": "One paragraph a customer's security team can act on.",
  "details": "",
  "action_required": "None for the hosted service. Self-hosted: upgrade.",
  "credit": "",
  "withdrawn": false,
  "withdrawn_reason": ""
}
```
