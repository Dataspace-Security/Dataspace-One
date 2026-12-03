// Package aigov joins hosts already seen on AI events with the tier the
// workspace labelled. It does not record a vendor contract or which data
// was sent.
package aigov

import "github.com/dataspace-security/dssone/internal/server/store"

// Row is one host in the report. Tier is empty when the workspace has not labelled it.
type Row struct {
	Host    string `json:"host"`
	Prompts int    `json:"prompts"`
	Tier    string `json:"tier,omitempty"`
}

// Join matches seen hosts to labels. A host with no label has an empty tier.
func Join(seen []store.SeenAIHost, tiers []store.AIHostTier) []Row {
	label := make(map[string]string, len(tiers))
	for _, t := range tiers {
		label[t.Host] = t.Tier
	}
	out := make([]Row, 0, len(seen))
	for _, s := range seen {
		out = append(out, Row{Host: s.Host, Prompts: s.Prompts, Tier: label[s.Host]})
	}
	return out
}
