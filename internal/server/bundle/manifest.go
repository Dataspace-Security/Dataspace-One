package bundle

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A manifest is what a bundle contains, in the terms an administrator edits:
// which policies at which versions, and which classifiers. It is recorded
// beside every bundle at publish time (migration 0092) so the console can say
// what is live, what is not yet, and how two versions differ, without reading
// megabytes of signed payload to find out.
//
// Every entry carries a hash of exactly what was compiled for it. Comparing
// hashes, not version numbers, is deliberate: a policy's name, severity and
// order live on the policy row and change without a new version, yet they are
// compiled into the bundle and change what endpoints do.
//
// One function builds a manifest from a compiled policy.Bundle (ManifestOf),
// and it serves three callers: a publish records it, an old bundle with no
// recorded manifest has it derived from its payload, and the draft -- what a
// publish would ship now -- is assembled from the same pieces. A hash cannot
// mean one thing at publish time and another at review time.

// Classifier kinds, in the order the console lists them.
const (
	KindPolicy      = "policy"
	KindDetector    = "detector"
	KindFingerprint = "fingerprint"
	KindDataset     = "dataset"
	// KindDatasetDropped is a name a policy still uses and the catalog
	// does not have. It is a manifest entry so the difference between two
	// publishes shows the hole.
	KindDatasetDropped   = "dataset_dropped"
	KindLabel            = "label"
	KindDestinationGroup = "destination_group"
	// KindDetectorOff is a built-in detector the tenant switched off: one
	// entry per id, so switching one off is an added change and switching
	// it back on a removed one.
	KindDetectorOff = "detector_off"
)

type Manifest struct {
	Policies    []ManifestPolicy     `json:"policies"`
	Classifiers []ManifestClassifier `json:"classifiers"`
}

// ManifestPolicy is one compiled policy. Rule is the compiled form itself --
// small, and what a reviewer wants to diff -- so a comparison never needs the
// payload.
type ManifestPolicy struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Version int             `json:"version"`
	Hash    string          `json:"hash"`
	Rule    json.RawMessage `json:"rule"`
}

// ManifestClassifier is one custom detector, fingerprint, dataset or label.
// Summary is a few words a reviewer can read ("1,204 records", "rank 40"); the
// hash is what decides whether it changed.
type ManifestClassifier struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Hash    string `json:"hash"`
	Summary string `json:"summary,omitempty"`
}

func digest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// Every input is a plain struct of strings, numbers and slices.
		panic(fmt.Sprintf("bundle: manifest digest: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func policyEntry(p policy.Policy) ManifestPolicy {
	rule, err := json.Marshal(p)
	if err != nil {
		panic(fmt.Sprintf("bundle: manifest policy: %v", err))
	}
	sum := sha256.Sum256(rule)
	return ManifestPolicy{ID: p.ID, Name: p.Name, Version: p.Version,
		Hash: hex.EncodeToString(sum[:]), Rule: rule}
}

func detectorEntry(spec detection.PatternSpec) ManifestClassifier {
	summary := "pattern"
	if len(spec.Keywords) > 0 {
		summary = plural(len(spec.Keywords), "keyword", "keywords")
	}
	return ManifestClassifier{Kind: KindDetector, Name: spec.ID, Hash: digest(spec), Summary: summary}
}

func labelEntry(l detection.Label) ManifestClassifier {
	return ManifestClassifier{Kind: KindLabel, Name: l.Name, Hash: digest(l),
		Summary: fmt.Sprintf("rank %d", l.Rank)}
}

// The filters themselves are reduced to their SHA-256, and the salt is left
// out: the draft is computed from store digests that never open a sealed
// salt, and a salt does not change what an index matches.
func fingerprintEntry(name string, shingles, hashes int, bitsSHA256 []byte) ManifestClassifier {
	return ManifestClassifier{Kind: KindFingerprint, Name: name,
		Hash: digest(struct {
			Name     string `json:"name"`
			Shingles int    `json:"shingles"`
			Hashes   int    `json:"hashes"`
			Bits     string `json:"bits_sha256"`
		}{name, shingles, hashes, hex.EncodeToString(bitsSHA256)}),
		Summary: plural(shingles, "shingle", "shingles")}
}

func groupEntry(spec policy.DestinationGroupSpec) ManifestClassifier {
	summary := ""
	if len(spec.Domains) > 0 {
		summary = plural(len(spec.Domains), "pattern", "patterns")
	}
	if spec.Kind != "" {
		if summary != "" {
			summary += ", "
		}
		summary += "kind " + spec.Kind
	}
	// The account kind is what a group says about whose account the
	// destinations are; "mixed" (the default) says nothing and is left out of
	// the summary for the same reason the console does.
	if spec.AccountKind != "" && spec.AccountKind != "mixed" {
		if summary != "" {
			summary += ", "
		}
		summary += spec.AccountKind + " account"
	}
	return ManifestClassifier{Kind: KindDestinationGroup, Name: spec.Slug,
		Hash: digest(spec), Summary: summary}
}

func detectorOffEntries(ids []string) []ManifestClassifier {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	out := make([]ManifestClassifier, 0, len(sorted))
	for _, id := range sorted {
		out = append(out, ManifestClassifier{Kind: KindDetectorOff, Name: id,
			Hash: digest(struct {
				Off string `json:"off"`
			}{id}), Summary: "built-in detector switched off"})
	}
	return out
}

func groupEntries(in map[string]policy.DestinationGroupSpec) []ManifestClassifier {
	out := make([]ManifestClassifier, 0, len(in))
	for _, spec := range in {
		out = append(out, groupEntry(spec))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func datasetEntry(name string, fields []string, records, hashes int, linked bool, bitsSHA256 []byte) ManifestClassifier {
	return ManifestClassifier{Kind: KindDataset, Name: name,
		Hash: digest(struct {
			Name    string   `json:"name"`
			Fields  []string `json:"fields"`
			Records int      `json:"records"`
			Hashes  int      `json:"hashes"`
			Linked  bool     `json:"linked"`
			Bits    string   `json:"bits_sha256"`
		}{name, fields, records, hashes, linked, hex.EncodeToString(bitsSHA256)}),
		Summary: plural(records, "record", "records")}
}

func sha(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// ManifestOf describes a compiled bundle.
func ManifestOf(b policy.Bundle) Manifest {
	m := assemble(b.Policies, b.CustomDetectors, b.Labels,
		fingerprintEntries(b.Fingerprints), datasetEntries(b.Datasets),
		groupEntries(b.DestinationGroups))
	m.Classifiers = append(m.Classifiers, detectorOffEntries(b.DisabledDetectors)...)
	return m
}

func fingerprintEntries(in []fingerprint.Index) []ManifestClassifier {
	out := make([]ManifestClassifier, 0, len(in))
	for _, f := range in {
		// The draft side hashes bits || passages in the database
		// (store.FingerprintDigests); the live side must hash the same bytes,
		// or every fingerprint with passages shows as changed for ever.
		out = append(out, fingerprintEntry(f.Name, f.Shingles, f.Hashes,
			sha(append(append([]byte{}, f.Bits...), f.Passages...))))
	}
	return out
}

func datasetEntries(in []edm.Index) []ManifestClassifier {
	out := make([]ManifestClassifier, 0, len(in))
	for _, d := range in {
		out = append(out, datasetEntry(d.Dataset, d.Fields, d.Records, d.Hashes, d.Linked, sha(d.Bits)))
	}
	return out
}

func assemble(policies []policy.Policy, detectors []detection.PatternSpec, labels []detection.Label,
	fingerprints, datasets, groups []ManifestClassifier) Manifest {

	m := Manifest{
		Policies: make([]ManifestPolicy, 0, len(policies)),
		Classifiers: make([]ManifestClassifier, 0,
			len(detectors)+len(labels)+len(fingerprints)+len(datasets)+len(groups)),
	}
	for _, p := range policies {
		m.Policies = append(m.Policies, policyEntry(p))
	}
	for _, d := range detectors {
		m.Classifiers = append(m.Classifiers, detectorEntry(d))
	}
	m.Classifiers = append(m.Classifiers, fingerprints...)
	m.Classifiers = append(m.Classifiers, datasets...)
	for _, l := range labels {
		m.Classifiers = append(m.Classifiers, labelEntry(l))
	}
	m.Classifiers = append(m.Classifiers, groups...)
	return m
}

// ManifestFor returns what a stored bundle contains: its recorded manifest,
// or one derived from its payload for a bundle published before manifests
// were recorded. ok is false only when neither is available -- the caller
// read the row without its payload, or the payload no longer decodes -- and
// the console then says the contents were not recorded.
func ManifestFor(b store.Bundle) (Manifest, bool) {
	if len(b.Manifest) > 0 {
		var m Manifest
		if err := json.Unmarshal(b.Manifest, &m); err == nil {
			return m, true
		}
	}
	if len(b.Payload) == 0 {
		return Manifest{}, false
	}
	var decoded policy.Bundle
	if err := json.Unmarshal(b.Payload, &decoded); err != nil {
		return Manifest{}, false
	}
	return ManifestOf(decoded), true
}

// Draft is what a publish would ship right now: the manifest of the tenant's
// enabled policies and current classifiers, assembled from the same pieces
// Publish compiles, but with fingerprints and datasets reduced to digests in
// the database rather than loaded and unsealed.
//
// It returns the compiled policies too, for callers that need to check them
// (the plan gate) without a second read.
func (s *Service) Draft(ctx context.Context, tenantID uuid.UUID) (Manifest, error) {
	compiled, err := s.compiledPolicies(ctx, tenantID)
	if err != nil {
		return Manifest{}, err
	}
	if on, err := s.failClosedBlocking(ctx, tenantID); err != nil {
		return Manifest{}, err
	} else {
		applyFailClosed(compiled, on)
	}
	// The digest the approval flow records is Digest(ManifestOf(b)) of what a
	// publish would ship, and publish expands the groups into the policies
	// before signing (groupsFor in PublishWith). Draft must do the same, or
	// the digest a second person approved would not match the digest the
	// bundle it actually ships carries.
	groups, err := s.groupsFor(ctx, tenantID, compiled)
	if err != nil {
		return Manifest{}, err
	}
	customs, err := s.db.ListCustomDetectors(ctx, tenantID)
	if err != nil {
		return Manifest{}, fmt.Errorf("bundle: custom detectors: %w", err)
	}
	specs := make([]detection.PatternSpec, 0, len(customs))
	for _, c := range customs {
		specs = append(specs, c.Spec())
	}
	labels, err := s.labelsFor(ctx, tenantID)
	if err != nil {
		return Manifest{}, err
	}

	// Mirrors fingerprintsFor and datasetsFor: no source, nothing carried.
	var fps, dss []ManifestClassifier
	if s.fingerprints != nil {
		rows, err := s.db.FingerprintDigests(ctx, tenantID)
		if err != nil {
			return Manifest{}, err
		}
		for _, f := range rows {
			fps = append(fps, fingerprintEntry(f.Name, f.Shingles, f.Hashes, f.BitsSHA256))
		}
	}
	if s.datasets != nil {
		if names := referencedDatasets(compiled); len(names) > 0 {
			rows, err := s.db.DatasetDigests(ctx, tenantID, names)
			if err != nil {
				return Manifest{}, err
			}
			// datasetsFor returns them in the store's name order too.
			for _, d := range rows {
				dss = append(dss, datasetEntry(d.Name, d.Fields, d.Records, d.Hashes, d.Linked, d.BitsSHA256))
			}
		}
	}
	off, err := s.db.DisabledDetectorIDs(ctx, tenantID)
	if err != nil {
		return Manifest{}, fmt.Errorf("bundle: disabled detectors: %w", err)
	}
	m := assemble(compiled, specs, labels, fps, dss, groupEntries(groups))
	m.Classifiers = append(m.Classifiers, detectorOffEntries(off)...)
	// Publish records a dataset a policy names and this bundle did not load.
	// Draft has to record the same rows, or the approval digest is not the
	// manifest that ships and "pending changes" never returns to zero.
	loaded := map[string]bool{}
	for _, d := range dss {
		loaded[d.Name] = true
	}
	if s.datasets == nil {
		loaded = map[string]bool{}
	}
	for _, name := range referencedDatasets(compiled) {
		if loaded[name] {
			continue
		}
		m.Classifiers = append(m.Classifiers, ManifestClassifier{
			Kind: KindDatasetDropped, Name: name, Hash: digest("dropped:" + name),
			Summary: "named by a policy and missing from the catalog; that condition cannot match",
		})
	}
	return m, nil
}

// Change is one difference between two manifests.
type Change struct {
	Kind string `json:"kind"`
	// ID is the policy id, or the classifier's name (which is its identity).
	ID   string `json:"id"`
	Name string `json:"name"`
	// Change is added, changed or removed here. The API refines a policy's
	// added into enabled and its removed into disabled or deleted, which only
	// the current policy table can tell apart.
	Change      string `json:"change"`
	FromVersion int    `json:"from_version,omitempty"`
	ToVersion   int    `json:"to_version,omitempty"`
	// Before and After are the compiled rules, for a policy.
	Before json.RawMessage `json:"before,omitempty"`
	After  json.RawMessage `json:"after,omitempty"`
	// Summary is the classifier's own few words, from the newer side.
	Summary string `json:"summary,omitempty"`
}

// Diff lists what changed between two manifests: policies first, in the
// newer manifest's order and then removals; classifiers by kind and name.
func Diff(from, to Manifest) []Change {
	var out []Change

	old := make(map[string]ManifestPolicy, len(from.Policies))
	for _, p := range from.Policies {
		old[p.ID] = p
	}
	seen := make(map[string]bool, len(to.Policies))
	for _, p := range to.Policies {
		seen[p.ID] = true
		prev, ok := old[p.ID]
		switch {
		case !ok:
			out = append(out, Change{Kind: KindPolicy, ID: p.ID, Name: p.Name, Change: "added",
				ToVersion: p.Version, After: p.Rule})
		case prev.Hash != p.Hash:
			out = append(out, Change{Kind: KindPolicy, ID: p.ID, Name: p.Name, Change: "changed",
				FromVersion: prev.Version, ToVersion: p.Version, Before: prev.Rule, After: p.Rule})
		}
	}
	for _, p := range from.Policies {
		if !seen[p.ID] {
			out = append(out, Change{Kind: KindPolicy, ID: p.ID, Name: p.Name, Change: "removed",
				FromVersion: p.Version, Before: p.Rule})
		}
	}

	key := func(c ManifestClassifier) string { return c.Kind + "\x00" + c.Name }
	oldC := make(map[string]ManifestClassifier, len(from.Classifiers))
	for _, c := range from.Classifiers {
		oldC[key(c)] = c
	}
	newC := make(map[string]ManifestClassifier, len(to.Classifiers))
	for _, c := range to.Classifiers {
		newC[key(c)] = c
	}
	var cls []Change
	for k, c := range newC {
		prev, ok := oldC[k]
		switch {
		case !ok:
			cls = append(cls, Change{Kind: c.Kind, ID: c.Name, Name: c.Name, Change: "added", Summary: c.Summary})
		case prev.Hash != c.Hash:
			cls = append(cls, Change{Kind: c.Kind, ID: c.Name, Name: c.Name, Change: "changed", Summary: c.Summary})
		}
	}
	for k, c := range oldC {
		if _, ok := newC[k]; !ok {
			cls = append(cls, Change{Kind: c.Kind, ID: c.Name, Name: c.Name, Change: "removed", Summary: c.Summary})
		}
	}
	rank := map[string]int{KindDetector: 0, KindFingerprint: 1, KindDataset: 2, KindDatasetDropped: 2, KindLabel: 3,
		KindDestinationGroup: 4}
	sort.Slice(cls, func(i, j int) bool {
		if cls[i].Kind != cls[j].Kind {
			return rank[cls[i].Kind] < rank[cls[j].Kind]
		}
		return cls[i].Name < cls[j].Name
	})
	return append(out, cls...)
}

// Digest is a short, stable fingerprint of what a manifest contains: every
// policy and classifier with its hash, order-independent. A publish that
// waits for a second person's approval records the digest of the draft it
// was asked for, and is refused at approval if the draft no longer matches
// -- otherwise the approver would be signing off a bundle nobody reviewed.
func Digest(m Manifest) string {
	lines := make([]string, 0, len(m.Policies)+len(m.Classifiers))
	for _, p := range m.Policies {
		lines = append(lines, "policy\x00"+p.ID+"\x00"+p.Hash)
	}
	for _, c := range m.Classifiers {
		lines = append(lines, c.Kind+"\x00"+c.Name+"\x00"+c.Hash)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}
