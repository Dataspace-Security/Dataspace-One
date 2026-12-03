package agent

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"

	patchengine "github.com/dataspace-security/dssone/internal/agent/patch"
	"github.com/dataspace-security/dssone/internal/agent/software"
	"github.com/dataspace-security/dssone/internal/agent/vuln"
)

// assessVulnerabilities matches software this agent just listed, and the OS
// version when the platform can read one, to the signed catalogue. A fetch
// that fails leaves the last verified catalogue in place. Nothing here calls
// NVD or scans another host.
func (a *Agent) assessVulnerabilities(ctx context.Context, plat patchengine.Platform, items []software.Item) {
	api := a.api()
	if api == nil || len(a.id.BundleSigningKey) != ed25519.PublicKeySize {
		return
	}
	dir := filepath.Join(a.cfg.DataDir, "vuln")
	pub := ed25519.PublicKey(a.id.BundleSigningKey)
	if raw, err := api.VulnCatalogue(ctx); err != nil {
		a.log.Debug("vulnerability catalogue was not fetched; using the last verified copy", "err", err)
	} else if len(raw) > 0 {
		if err := vuln.Store(dir, raw, pub); err != nil {
			a.log.Warn("vulnerability catalogue refused", "err", err)
		}
	}
	cat, err := vuln.Load(dir, pub)
	if err != nil {
		return
	}
	observed := make([]vuln.Observed, 0, len(items)+1)
	for _, it := range items {
		observed = append(observed, vuln.Observed{Name: it.Name, Version: it.Version})
	}
	if plat != nil {
		if facts, ferr := plat.Facts(); ferr == nil && strings.TrimSpace(facts.OSVersion) != "" {
			name := facts.OS
			if name == "" {
				name = "os"
			}
			observed = append(observed, vuln.Observed{Name: name, Version: facts.OSVersion})
		}
	}
	findings := vuln.Match(cat.Records, observed)
	if err := api.PublishVulnFindings(ctx, findings); err != nil {
		a.log.Debug("vulnerability findings were not reported", "err", err)
	}
}
