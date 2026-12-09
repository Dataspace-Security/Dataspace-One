package ingest

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Policy context and label source on an event (PRD 3.2, 1.4).
//
// Like the rest of the envelope, these are the endpoint's claims. They decide
// nothing on the server -- the verdict was already taken on the device -- but
// they feed the simulator's replay and the label history, so they are bounded
// and kept to their vocabularies here: a value outside one is dropped, never
// stored and never an error that would lose the event.

// maxContextString bounds a site, country or owner name.
const maxContextString = 256

var labelSources = []string{
	protocol.LabelSourceContent, protocol.LabelSourceFloor, protocol.LabelSourceRule, protocol.LabelSourceInherited,
}

// applyEventLifecycle copies the checked context and label source onto in.
func applyEventLifecycle(in *store.IncomingEvent, ev protocol.Event) {
	if slices.Contains(labelSources, ev.Classification.Source) {
		in.LabelSource = ev.Classification.Source
	}
	switch in.LabelSource {
	case protocol.LabelSourceRule:
		in.LabelRuleID = envelopeToken(ev.Classification.RuleID, 64)
	case protocol.LabelSourceInherited:
		in.LabelInheritedFrom = truncate(ev.Classification.InheritedFrom, 4096)
	}
	in.PolicyContext = checkedContext(ev.Context)
}

// checkedContext is the context bounded to what the evaluator could have
// used, as JSON; nil when nothing is left.
func checkedContext(c *protocol.EventContext) []byte {
	if c.Empty() {
		return nil
	}
	out := protocol.EventContext{
		CorporateNetwork: c.CorporateNetwork,
		Site:             truncate(strings.TrimSpace(c.Site), maxContextString),
		FileOwner:        truncate(strings.TrimSpace(c.FileOwner), maxContextString),
	}
	if o := c.UTCOffsetMinutes; o != nil && *o >= -14*60 && *o <= 14*60 {
		m := *o
		out.UTCOffsetMinutes = &m
	}
	if cc := strings.TrimSpace(c.Country); len(cc) == 2 {
		out.Country = strings.ToUpper(cc)
	}
	if policy.RiskBandRank(c.UserRisk) > 0 {
		out.UserRisk = strings.ToLower(strings.TrimSpace(c.UserRisk))
	}
	for k, v := range c.Compliance {
		if slices.Contains(policy.ComplianceChecks, k) {
			if out.Compliance == nil {
				out.Compliance = map[string]bool{}
			}
			out.Compliance[k] = v
		}
	}
	if out.Empty() {
		return nil
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return raw
}
