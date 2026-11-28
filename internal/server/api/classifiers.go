package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The Classifiers library: every way a policy can recognise data, in one
// list, each with the policies that use it and whether what is saved is
// what devices have.
//
// Kinds: detector (built in, from the content pack), custom_detector,
// fingerprint, dataset, label (built-in or the tenant's own).

type classifierUse struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type classifierEntry struct {
	Kind string `json:"kind"`
	// ID is what a policy names: the detector id, custom_<slug>, or the
	// fingerprint, dataset or label name.
	ID      string `json:"id"`
	Name    string `json:"name"`
	Summary string `json:"summary,omitempty"`
	BuiltIn bool   `json:"built_in,omitempty"`
	// Status is how the tenant-wide live bundle compares with what is saved:
	// live, changed (saved differs from live), unpublished (saved, not yet
	// on devices), not_shipped (a dataset no enabled policy uses, so no
	// bundle carries it), or built_in.
	Status string          `json:"status"`
	UsedBy []classifierUse `json:"used_by"`
	// Enabled is set for a built-in detector: false when the tenant switched
	// it off. Its status is then "changed" until a publish carries the
	// switch to devices (and again after switching it back on).
	Enabled *bool `json:"enabled,omitempty"`
}

// handleListClassifiers is GET /api/v1/classifiers. Readable by every role,
// like each classifier's own list.
func (s *Server) handleListClassifiers(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()

	// Who uses what: every policy, enabled or not, at its current version.
	policies, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	uses := map[string][]classifierUse{} // "<kind>\x00<id>"
	add := func(kind, id string, u classifierUse) {
		key := kind + "\x00" + strings.ToLower(id)
		for _, have := range uses[key] {
			if have.ID == u.ID {
				return
			}
		}
		uses[key] = append(uses[key], u)
	}
	for _, p := range policies {
		var doc policy.PolicyDocument
		if json.Unmarshal(p.Document, &doc) != nil {
			continue
		}
		u := classifierUse{ID: p.ID.String(), Name: p.Name, Enabled: p.Enabled}
		walkData(doc.Match, func(d policy.DataCondition) {
			if d.Detector != "" {
				kind := "detector"
				if strings.HasPrefix(d.Detector, detection.CustomPrefix) {
					kind = "custom_detector"
				}
				add(kind, d.Detector, u)
			}
			if d.Fingerprint != "" {
				add("fingerprint", d.Fingerprint, u)
			}
			if d.Dataset != "" {
				add("dataset", d.Dataset, u)
			}
			if d.Label != "" {
				add("label", d.Label, u)
			}
		})
	}

	// What is saved versus what the tenant-wide bundle carries.
	saved, live := map[string]string{}, map[string]string{}
	if s.bundles != nil {
		if draft, err := s.bundles.Draft(ctx, tenantID); err == nil {
			for _, c := range draft.Classifiers {
				saved[c.Kind+"\x00"+strings.ToLower(c.Name)] = c.Hash
			}
		}
		if latest, err := s.db.LatestBundlePerScope(ctx, tenantID); err == nil {
			for _, b := range latest {
				if b.DeviceGroupID != nil {
					continue
				}
				if m, ok := bundle.ManifestFor(b); ok {
					for _, c := range m.Classifiers {
						live[c.Kind+"\x00"+strings.ToLower(c.Name)] = c.Hash
					}
				}
			}
		}
	}
	status := func(manifestKind, id string) string {
		key := manifestKind + "\x00" + strings.ToLower(id)
		draft, inDraft := saved[key]
		have, isLive := live[key]
		switch {
		case !inDraft && manifestKind == bundle.KindDataset:
			return "not_shipped"
		case !inDraft:
			return "unpublished"
		case !isLive:
			return "unpublished"
		case draft != have:
			return "changed"
		}
		return "live"
	}

	var out []classifierEntry
	entry := func(kind, id, name, summary, st string, builtIn bool) {
		e := classifierEntry{Kind: kind, ID: id, Name: name, Summary: summary, BuiltIn: builtIn,
			Status: st, UsedBy: uses[kind+"\x00"+strings.ToLower(id)]}
		if e.UsedBy == nil {
			e.UsedBy = []classifierUse{}
		}
		out = append(out, e)
	}

	offList, err := s.db.DisabledDetectorIDs(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	off := map[string]bool{}
	for _, id := range offList {
		off[id] = true
	}
	for _, id := range s.content.Detectors {
		st := "built_in"
		_, liveOff := live[bundle.KindDetectorOff+"\x00"+strings.ToLower(id)]
		if off[id] != liveOff {
			st = "changed"
		}
		entry("detector", id, id, "built-in detector", st, true)
		on := !off[id]
		out[len(out)-1].Enabled = &on
	}
	custom, err := s.db.ListCustomDetectors(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range custom {
		id := detection.CustomPrefix + d.Slug
		summary := "pattern"
		if len(d.Keywords) > 0 {
			summary = fmt.Sprintf("%d keyword%s", len(d.Keywords), pluralWord(len(d.Keywords), "", "s"))
		}
		entry("custom_detector", id, d.Name, summary, status(bundle.KindDetector, id), false)
	}
	prints, err := s.db.ListFingerprints(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, f := range prints {
		entry("fingerprint", f.Name, f.Name, fmt.Sprintf("%d shingles", f.Shingles),
			status(bundle.KindFingerprint, f.Name), false)
	}
	sets, err := s.db.ListDatasets(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range sets {
		entry("dataset", d.Name, d.Name, fmt.Sprintf("%d records · %s", d.Records, strings.Join(d.Fields, ", ")),
			status(bundle.KindDataset, d.Name), false)
	}
	for _, l := range []detection.Label{detection.Public, detection.Internal, detection.Confidential, detection.Restricted} {
		entry("label", l.Name, l.Name, fmt.Sprintf("rank %d", l.Rank), "built_in", true)
	}
	labels, err := s.db.ListTenantLabels(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, l := range labels {
		entry("label", l.Name, l.Name, fmt.Sprintf("rank %d", l.Rank), status(bundle.KindLabel, l.Name), false)
	}

	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return classifierOrder(out[i].Kind) < classifierOrder(out[j].Kind)
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"classifiers": out})
}

func classifierOrder(kind string) int {
	switch kind {
	case "custom_detector":
		return 0
	case "fingerprint":
		return 1
	case "dataset":
		return 2
	case "label":
		return 3
	}
	return 4
}

// walkData calls f for every data condition in c.
func walkData(c policy.Condition, f func(policy.DataCondition)) {
	for _, sub := range c.All {
		walkData(sub, f)
	}
	for _, sub := range c.Any {
		walkData(sub, f)
	}
	if c.Not != nil {
		walkData(*c.Not, f)
	}
	if c.Data != nil {
		f(*c.Data)
	}
}
