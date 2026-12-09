package agentapi

import (
	"encoding/json"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Bounds on a heartbeat's security-product list (0481): what a device says
// about its antivirus is shown to people and drives a coverage gap, so it is
// held to a size and a known vocabulary before it is stored.
const (
	maxSecurityProducts = 20
	maxProductMissing   = 8
)

// securityProducts checks a heartbeat's antivirus/EDR list and encodes it for
// storage. Nil (the agent did not say) stays nil so the stored list is kept;
// an empty list is stored as one (it looked and found none).
func securityProducts(in []protocol.SecurityProduct) []byte {
	if in == nil {
		return nil
	}
	out := make([]protocol.SecurityProduct, 0, min(len(in), maxSecurityProducts))
	for _, p := range in {
		if len(out) == maxSecurityProducts {
			break
		}
		p.ID = clipString(p.ID, 40)
		p.Name = clipString(p.Name, 100)
		if p.ID == "" || p.Name == "" {
			continue
		}
		switch p.Exclusions {
		case protocol.ExclusionsOK, protocol.ExclusionsMissing, protocol.ExclusionsUnknown:
		default:
			p.Exclusions = protocol.ExclusionsUnknown
		}
		if p.Exclusions != protocol.ExclusionsMissing {
			p.Missing = nil
		}
		if len(p.Missing) > maxProductMissing {
			p.Missing = p.Missing[:maxProductMissing]
		}
		for i := range p.Missing {
			p.Missing[i] = clipString(p.Missing[i], 260)
		}
		out = append(out, p)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return b
}
