package store

import (
	"encoding/json"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// applyEventContext restores the policy context a stored event was decided in
// (events.policy_context, protocol.EventContext) onto its replay input, so the
// simulator's verdict agrees with the endpoint's for time, network, location,
// risk, compliance and owner conditions. Nothing stored -- an older agent --
// leaves every context fact unknown, which matches no context condition: the
// replay does not invent what the agent never reported.
func applyEventContext(in *policy.Input, raw []byte) {
	if len(raw) == 0 {
		return
	}
	var c protocol.EventContext
	if err := json.Unmarshal(raw, &c); err != nil {
		return
	}
	if c.UTCOffsetMinutes != nil {
		in.LocalZone = time.FixedZone("", *c.UTCOffsetMinutes*60)
	}
	in.CorporateNetwork = c.CorporateNetwork
	in.Site, in.Country = c.Site, c.Country
	in.UserRisk = c.UserRisk
	in.Compliance = c.Compliance
	in.FileOwner = c.FileOwner
}
