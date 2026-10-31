package bundletool

// Inspect a .pmb bundle: extract it safely, parse the manifest, validate the
// schema, optionally verify the Ed25519 signature against a public key, and
// report per-package payload presence/hash status.

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// InspectResult is a parsed, checked view of a bundle for display.
type InspectResult struct {
	Manifest   *manifest.Manifest
	SchemaErr  error // nil => schema ok
	SigChecked bool
	SigErr     error // only meaningful when SigChecked
	Packages   []InspectPackage
}

// InspectPackage is one package's payload status within the bundle.
type InspectPackage struct {
	manifest.Package
	Status string // "ok" | "MISSING" | "HASH MISMATCH"
}

// Inspect extracts and checks bundle. When pubPath != "" the signature is
// verified against that public key.
func Inspect(bundlePath, pubPath string) (*InspectResult, error) {
	dir, err := os.MkdirTemp("", "dssonectl-inspect-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ex, err := manifest.ExtractSafe(bundlePath, dir, manifest.Limits{MaxFiles: 500})
	if err != nil {
		return nil, err
	}
	m, err := manifest.Parse(ex.ManifestBytes)
	if err != nil {
		return nil, err
	}
	r := &InspectResult{Manifest: m}
	r.SchemaErr = m.ValidateSchema(time.Now())
	if pubPath != "" {
		r.SigChecked = true
		pub, err := manifest.LoadPublic(pubPath)
		if err != nil {
			return nil, err
		}
		r.SigErr = manifest.Verify(pub, ex.ManifestBytes, ex.Signature)
	}
	for _, p := range m.Packages {
		f, ok := ex.Files[p.File.Name]
		status := "ok"
		if !ok {
			status = "MISSING"
		} else if f.SHA256 != p.File.SHA256 || f.Size != p.File.Size {
			status = "HASH MISMATCH"
		}
		r.Packages = append(r.Packages, InspectPackage{Package: p, Status: status})
	}
	return r, nil
}

// Fprint writes a human-readable inspection report to w, mirroring pmctl
// inspect's output.
func (r *InspectResult) Fprint(w io.Writer) {
	m := r.Manifest
	fmt.Fprintf(w, "bundle_id %s  source %s  sequence %d  key %s\ncreated %s  expires %s\n",
		m.BundleID, m.Source, m.Sequence, m.KeyID, m.CreatedAt.Format(time.RFC3339), m.ExpiresAt.Format(time.RFC3339))
	if r.SchemaErr != nil {
		fmt.Fprintln(w, "SCHEMA: FAIL —", r.SchemaErr)
	} else {
		fmt.Fprintln(w, "SCHEMA: ok")
	}
	if r.SigChecked {
		if r.SigErr != nil {
			fmt.Fprintln(w, "SIGNATURE: FAIL —", r.SigErr)
		} else {
			fmt.Fprintln(w, "SIGNATURE: ok")
		}
	}
	for _, p := range r.Packages {
		sha := p.File.SHA256
		if len(sha) > 16 {
			sha = sha[:16]
		}
		fmt.Fprintf(w, "  %-24s %-4s %-10s %-9s %10d  %s  %s\n",
			p.PackageID, p.Kind, p.KB+p.ProductCode, p.Severity, p.File.Size, sha, p.Status)
	}
}
