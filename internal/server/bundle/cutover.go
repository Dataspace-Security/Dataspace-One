package bundle

import (
	"encoding/json"

	"github.com/dataspace-security/dssone/internal/policy"
)

// AlignPreCutover reads a bundle published before migration 0124 the way
// ingest treats it, for comparing it with a draft.
//
// 0124 rewrote every stored policy's create_incident to what the verdict
// rule did (policy.Verdict.OpensIncidentByDefault). A bundle compiled before
// that still carries the old value -- typically a true on a log policy that
// the editor ticked by default and that never opened anything -- so its
// hash differs from the draft's even though nobody changed the policy and a
// publish would change nothing the policy does: ingest ignores the flag on a
// pre-cutover bundle and applies the verdict rule.
//
// For each live policy whose hash differs from the draft's, the live entry
// is replaced by the draft's when ALL of these hold:
//
//   - the draft's create_incident is its verdict's default, so the draft
//     says what the live bundle already does (an author's explicit choice
//     that differs from the verdict rule is never hidden);
//   - the draft with create_incident set to the live value hashes exactly
//     to the live entry, so create_incident is the only difference -- same
//     version, name, severity, order, match and everything else. Any edit
//     made since the upgrade writes a new version and so still shows.
//
// Anything that cannot be decoded is left as it was, which shows as a
// change: the safe direction. Call it only for a bundle whose
// HonoursCreateIncident is false. The signed bundle and its recorded
// manifest are not touched; this changes only the in-memory comparison.
func AlignPreCutover(live, draft Manifest) Manifest {
	drafts := make(map[string]ManifestPolicy, len(draft.Policies))
	for _, p := range draft.Policies {
		drafts[p.ID] = p
	}
	out := Manifest{Policies: make([]ManifestPolicy, len(live.Policies)), Classifiers: live.Classifiers}
	copy(out.Policies, live.Policies)
	for i, was := range out.Policies {
		now, ok := drafts[was.ID]
		if !ok || now.Hash == was.Hash {
			continue
		}
		var p policy.Policy
		if err := json.Unmarshal(now.Rule, &p); err != nil {
			continue
		}
		if p.Action.CreateIncident != p.Action.Verdict.OpensIncidentByDefault() {
			continue
		}
		var old struct {
			Action struct {
				CreateIncident *bool `json:"create_incident"`
			} `json:"action"`
		}
		if err := json.Unmarshal(was.Rule, &old); err != nil || old.Action.CreateIncident == nil {
			continue
		}
		p.Action.CreateIncident = *old.Action.CreateIncident
		if policyEntry(p).Hash != was.Hash {
			continue
		}
		out.Policies[i] = now
	}
	return out
}
