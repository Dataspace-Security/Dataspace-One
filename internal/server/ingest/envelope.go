package ingest

import (
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Envelope bounds (PRD 50). The database checks the same ceilings (0450);
// these keep a misbehaving agent's value from ever reaching that check and
// failing the whole event over a field nothing depends on.
const (
	MaxCorrelationIDLen   = 128
	MaxSourceComponentLen = 64
)

// envelopeSeverity is the event's severity and whether the server derived it.
//
// An agent's own severity is taken when it is one of the four words; anything
// else -- absent (every agent before schema 2), misspelt, or invented -- is
// replaced by the derivation from the verdict and label, which is the rule
// this file's severityFor has applied to incidents since the first release.
// A derived severity is later raised to the risk band if the score is higher
// (store.RaiseSeverityForRisk), so "derived" here means "the server may still
// refine it". The policy's configured severity, when there is one, overrides
// both in Ingest.
func envelopeSeverity(sent, verdict, label string) (string, bool) {
	if s := strings.ToLower(strings.TrimSpace(sent)); protocol.SeverityRank(s) >= 0 {
		return s, false
	}
	return severityFor(verdict, label), true
}

// agentProvenance is what an endpoint may say about how it knows. Observed
// and inferred are both things an agent can honestly claim; admin_entered is
// not -- nobody at an endpoint is an administrator entering a record in the
// console -- so it, and anything unrecognised, is stored as observed, which
// is what an agent event is. Refusing the event over it would lose a real
// observation to a wrong label.
func agentProvenance(sent string) string {
	if strings.EqualFold(strings.TrimSpace(sent), protocol.ProvenanceInferred) {
		return protocol.ProvenanceInferred
	}
	return protocol.ProvenanceObserved
}

// envelopeToken keeps an identifier-shaped envelope value -- a correlation
// id, a component name, an OS name -- if it is one, and drops it otherwise.
//
// Letters, digits and . _ : - only, at most n bytes. These values are shown
// in the console, forwarded to every SIEM and used as an exact-match filter;
// a value with spaces, quotes, control characters or a megabyte of padding is
// not an identifier the agent meant to send, and an empty field is a better
// record than a mangled one. Dropped rather than rejected for the same reason
// as agentProvenance.
func envelopeToken(s string, n int) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > n {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == ':', c == '-':
		default:
			return ""
		}
	}
	return s
}
