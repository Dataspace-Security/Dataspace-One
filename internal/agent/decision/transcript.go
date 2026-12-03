package decision

import (
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// MaxTranscript is the most prompt or response text that leaves the endpoint.
const MaxTranscript = 4096

// transcriptText is the observed prompt or response when the bundle allows
// it. Anything else, including text over the cap, is empty.
func transcriptText(bundle *policy.Bundle, obs collector.Observation) string {
	if bundle == nil || !bundle.AITranscript {
		return ""
	}
	if obs.Channel != collector.ChannelAIPrompt && obs.Channel != collector.ChannelAIResponse {
		return ""
	}
	if len(obs.Inline) == 0 || len(obs.Inline) > MaxTranscript {
		return ""
	}
	return string(obs.Inline)
}
