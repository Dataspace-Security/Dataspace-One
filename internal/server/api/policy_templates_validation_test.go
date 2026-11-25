package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
)

// The catalogue is data, and data is where a wrong detector id, a channel no
// endpoint reports, or a verdict the server refuses ships silently: the
// gallery shows the card, the editor pre-fills it, and the refusal comes
// back as a red box on a page that promised one click.
//
// So every template runs through the same validate() a stored policy runs
// through, and every name in every document is checked against the real
// vocabulary: the built-in detector registry, the channel and destination
// sets this package's checks use, and the collector's operation set that
// policy eval matches on. The test runs without a database, the same
// reason the policy-document tests run without one.

func templateRequest(t *testing.T, tpl *policyTemplate) policyRequest {
	// The template's own name and verdict are what the editor pre-fills.
	req := policyRequest{
		Name:     tpl.Name,
		Severity: tpl.Severity,
		Document: tpl.Document,
	}
	if err := req.validate(); err != nil {
		t.Errorf("template %s does not pass the policy validator: %v", tpl.ID, err)
	}
	return req
}

// Every template is a rule the server would accept: same validator, same
// vocabulary, same refusals as a hand-written policy.
func TestEveryPolicyTemplatePassesValidation(t *testing.T) {
	for i := range policyTemplates {
		templateRequest(t, &policyTemplates[i])
	}
}

// The template ids are the deep-link target of a gallery card, so the id
// must be unique, and the pack ids must all be known to the handler's
// grouping.
func TestPolicyTemplateIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, tpl := range policyTemplates {
		if tpl.ID == "" {
			t.Errorf("template with no id")
			continue
		}
		if seen[tpl.ID] {
			t.Errorf("template id %q is used twice", tpl.ID)
		}
		seen[tpl.ID] = true
	}

	knownPacks := map[string]bool{}
	for _, p := range packMetaOrder {
		knownPacks[p.ID] = true
	}
	for _, tpl := range policyTemplates {
		if !knownPacks[tpl.Pack] {
			t.Errorf("template %s names pack %q, which the handler does not know", tpl.ID, tpl.Pack)
		}
	}
}

// A template's verdict is its badge, and only the three the product names
// are badges: the quietest, the question, the stop.
func TestPolicyTemplateVerdictsAreTheGallerysBadges(t *testing.T) {
	for _, tpl := range policyTemplates {
		switch tpl.Verdict {
		case VerdictRecord, VerdictWarn, VerdictBlock:
		default:
			t.Errorf("template %s verdict %q is not a record, warn or block badge", tpl.ID, tpl.Verdict)
		}
		if tpl.Severity == "" {
			t.Errorf("template %s has no severity", tpl.ID)
		}
		if !validSeverities[tpl.Severity] {
			t.Errorf("template %s severity %q is not one the server accepts", tpl.ID, tpl.Severity)
		}
		// The badge the card shows must be the verdict the document
		// carries: a card that says "Block" and pre-fills "warn" is the
		// gallery lying.
		if string(tpl.Document.Action.Verdict) != tpl.Verdict {
			t.Errorf("template %s shows verdict %s but its document carries %s",
				tpl.ID, tpl.Verdict, tpl.Document.Action.Verdict)
		}
		// Record is quiet on purpose: a "record" card that warns the user
		// is not a record.
		if tpl.Verdict == VerdictRecord && tpl.Document.Action.NotifyUser {
			t.Errorf("template %s is a record but would notify the user", tpl.ID)
		}
	}
}

// The shape contract the console relies on: the editor's form absorbs one
// clause per control -- a channel leaf, an operation leaf, a data row, a
// label row, a destination selector, an application selector, and an any
// group whose members are all data rows. A pre-fill that breaks the shape
// (a nested all, a not, a label inside the any group, two fields on one
// node) lands in the form's pass-through notice, and a template card that
// says "one click" and shows "these settings are kept as stored" is a
// card that did not do what it promised. The test walks every document
// the way stateFromDetail's own absorb does.
func TestPolicyTemplateDocumentsAreEditorShaped(t *testing.T) {
	// names reports which of two sub-selectors is set, for the message.
	names := func(s *policy.Subject, d *policy.DeviceSel) []string {
		var out []string
		if s != nil {
			out = append(out, "subject")
		}
		if d != nil {
			out = append(out, "device")
		}
		return out
	}

	// membersOf reports the clauses of a document: one all's members, or
	// the single leaf itself.
	checkMembers := func(t *testing.T, tpl *policyTemplate, members []policy.Condition) {
		for _, m := range members {
			// One field per node, the editor's own formClauses rule.
			if m.All == nil && m.Any == nil && m.Not == nil {
				fields := 0
				if len(m.Channel) > 0 {
					fields++
				}
				if len(m.Operation) > 0 {
					fields++
				}
				if m.Data != nil {
					fields++
				}
				if m.Destination != nil {
					fields++
				}
				if m.Application != nil {
					fields++
				}
				if m.Subject != nil || m.Device != nil {
					// Neither selector has a form control at all; the
					// catalogue does not build for a directory that is
					// not built.
					t.Errorf("template %s uses %s, which the editor has no control for",
						tpl.ID, strings.Join(names(m.Subject, m.Device), " and "))
				}
				if fields > 1 {
					t.Errorf("template %s has a node with %d fields set", tpl.ID, fields)
				}
				if m.Data != nil && (m.Data.Dataset != "" || m.Data.Fingerprint != "" ||
					m.Data.MinRecords > 0 || m.Data.MinFields > 0 || m.Data.MinSimilarity > 0) {
					// The exact-match fields the catalogue does not start
					// from: a template is the first step, and the
					// editor's Exact match stays folded for a reason.
					t.Errorf("template %s's data clause names a dataset or fingerprint", tpl.ID)
				}
				continue
			}
			// A group node: only an any of data rows is a form shape.
			if m.Any != nil {
				for _, row := range m.Any {
					if row.Data == nil || row.Data.Detector == "" || row.Data.MinConfidence != 0 {
						t.Errorf("template %s's any group has a member the form's detector "+
							"mode does not build: %+v", tpl.ID, row)
					}
				}
				continue
			}
			if m.All != nil {
				// A nested all is not a shape the form's detector rows
				// build: "all of these" lives in the mode control, not
				// in the rule.
				t.Errorf("template %s has a nested all", tpl.ID)
				continue
			}
			if m.Not != nil {
				t.Errorf("template %s has a not clause", tpl.ID)
			}
		}
	}

	for i := range policyTemplates {
		tpl := &policyTemplates[i]
		m := tpl.Document.Match
		if m.All != nil {
			checkMembers(t, tpl, m.All)
		} else {
			checkMembers(t, tpl, []policy.Condition{m})
		}
	}
}

// Every detector id in the catalogue is one the deployment's built-in set
// reports. The built-in set is the floor: a content pack widens it, and a
// name that is in neither ships as a rule that never fires.
// everyDetector walks a condition the evaluator's own reference walk does,
// and reports the detector names it finds.
func everyDetector(c policy.Condition, into *[]string) {
	for _, sub := range c.All {
		everyDetector(sub, into)
	}
	for _, sub := range c.Any {
		everyDetector(sub, into)
	}
	if c.Not != nil {
		everyDetector(*c.Not, into)
	}
	if c.Data != nil && c.Data.Detector != "" {
		*into = append(*into, c.Data.Detector)
	}
}

func TestPolicyTemplateDetectorsAreBuiltIns(t *testing.T) {
	registry := detection.Default()
	for _, tpl := range policyTemplates {
		var names []string
		everyDetector(tpl.Document.Match, &names)
		for _, name := range names {
			if _, ok := registry.Get(name); !ok {
				t.Errorf("template %s names detector %q, which the built-in registry does not have", tpl.ID, name)
			}
		}
	}
}

// everySelector reports the channels, operations and destination kinds a
// condition names, walking it the way the evaluator does.
func everySelector(c policy.Condition, channels *[]policy.Channel, operations, kinds *[]string) {
	for _, sub := range c.All {
		everySelector(sub, channels, operations, kinds)
	}
	for _, sub := range c.Any {
		everySelector(sub, channels, operations, kinds)
	}
	if c.Not != nil {
		everySelector(*c.Not, channels, operations, kinds)
	}
	*channels = append(*channels, c.Channel...)
	*operations = append(*operations, c.Operation...)
	if c.Destination != nil {
		*kinds = append(*kinds, c.Destination.Kinds...)
	}
}

// Every channel, operation and destination kind in the catalogue is one the
// evaluator's vocabulary check accepts.
func TestPolicyTemplateChannelsAndKindsAreKnown(t *testing.T) {
	for _, tpl := range policyTemplates {
		var channels []policy.Channel
		var operations, kinds []string
		everySelector(tpl.Document.Match, &channels, &operations, &kinds)
		for _, ch := range channels {
			if !validPolicyChannels[ch] {
				t.Errorf("template %s names channel %q, which no endpoint reports", tpl.ID, ch)
			}
		}
		for _, op := range operations {
			if !validPolicyOperations[op] {
				t.Errorf("template %s names operation %q, which no endpoint reports", tpl.ID, op)
			}
		}
		for _, kind := range kinds {
			if !slices.Contains(policy.DestinationKinds, kind) {
				t.Errorf("template %s names destination kind %q, which is not a kind", tpl.ID, kind)
			}
		}
	}
}

// The country filter's own promise: the catalogue's only market-scoped
// pack is DPDP's, so ?country=india is the DPDP pack and nothing else, and
// the response's countries list says "india" and only "india".
func TestTheCountryFilterKeepsOnlyTheScopedTemplates(t *testing.T) {
	// Every country-scoped template is in the DPDP pack.
	for _, tpl := range policyTemplates {
		if tpl.Country != "" && tpl.Pack != PackDPDP {
			t.Errorf("template %s is scoped to %s outside the DPDP pack", tpl.ID, tpl.Country)
		}
	}

	india := filterTemplates("india")
	if len(india) == 0 {
		t.Fatal("the india filter keeps no template at all")
	}
	for _, tpl := range india {
		if tpl.Pack != PackDPDP {
			t.Errorf("the india filter keeps %s, which is not in the DPDP pack", tpl.ID)
		}
	}

	if got := catalogueCountries(); len(got) != 1 || got[0] != "india" {
		t.Errorf("catalogueCountries() = %v, want [india]", got)
	}

	// A market the catalogue has no pack for keeps nothing: the gallery
	// says so, it does not pretend.
	if got := filterTemplates("us"); len(got) != 0 {
		t.Errorf("the us filter keeps %d templates, want none", len(got))
	}
}

// Every string the gallery and the endpoint show a person is prose, and
// prose uses a real dash: a "--" reads as a typo on a card or in a block
// notice.
func TestPolicyTemplateCopyHasNoDoubleHyphen(t *testing.T) {
	check := func(where, s string) {
		if strings.Contains(s, "--") {
			t.Errorf("%s has %q: use an em dash or reword", where, s)
		}
	}
	for _, p := range packMetaOrder {
		check("pack "+p.ID+" label", p.Label)
		check("pack "+p.ID+" blurb", p.Blurb)
	}
	for _, tpl := range policyTemplates {
		check(tpl.ID+" title", tpl.Title)
		check(tpl.ID+" sentence", tpl.Sentence)
		check(tpl.ID+" name", tpl.Name)
		check(tpl.ID+" message", tpl.Message)
	}
}
