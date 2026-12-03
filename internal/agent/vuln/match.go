// Package vuln matches software the agent has already read to a signed
// vulnerability catalogue. It does not scan the network, other hosts, or
// open ports, and it does not call NVD. With no network it uses the last
// catalogue whose signature still verifies.
package vuln

import (
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Observed is one name and version the agent read on this machine.
// An empty version is not a reading, and it never becomes a finding.
type Observed struct {
	Name    string
	Version string
}

// Match returns a finding only when a catalogue row's product and version
// are the product and version the agent read. The comparison is the whole
// name, so a shorter word inside a longer name does not match.
func Match(records []protocol.VulnRecord, observed []Observed) []protocol.VulnFinding {
	read := map[string]Observed{}
	for _, o := range observed {
		name := strings.TrimSpace(o.Name)
		version := strings.TrimSpace(o.Version)
		if name == "" || version == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := read[key]; ok {
			continue
		}
		read[key] = Observed{Name: name, Version: version}
	}
	seen := map[string]bool{}
	var out []protocol.VulnFinding
	for _, r := range records {
		product := strings.TrimSpace(r.Product)
		version := strings.TrimSpace(r.Version)
		cve := strings.TrimSpace(r.CVE)
		if product == "" || version == "" || cve == "" {
			continue
		}
		got, ok := read[strings.ToLower(product)]
		if !ok || got.Version != version {
			continue
		}
		key := strings.ToLower(product) + "\x00" + version + "\x00" + cve
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, protocol.VulnFinding{
			Product: got.Name,
			Version: got.Version,
			CVE:     cve,
			Title:   strings.TrimSpace(r.Title),
		})
	}
	return out
}
