package bundletool

// Build a signed .pmb bundle from a spec.json. This is the sign-what-you-store
// core of the retired pmctl build: read the spec, hash each payload, assemble
// a manifest, reserve a per-source sequence, Ed25519-sign the exact bytes and
// write the bundle.
//
// NOTE (behaviour change folded in Phase 6, recorded in FEAT-003): this build
// does NOT re-run acquisition-host Authenticode / EXE / MSIX re-verification.
// That enrichment was an acquisition-zone responsibility (it only ran on a
// connected downloader where fetch/auto pulled vendor files from the internet),
// and dssonectl is not an acquisition host. The .pmb is still Ed25519-signed
// and every endpoint re-verifies signature+hash+approval+entitlement before
// install, so the security guarantee is unchanged. The vendor_signature is
// taken from the spec when present, otherwise recorded as "not_checked".

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// SpecPackage is one entry of a spec.json: a manifest package without "file"
// but with "path" pointing at the downloaded vendor file. size and sha256 are
// computed at build time.
type SpecPackage struct {
	manifest.Package
	Path string `json:"path"`
}

// BuildOpts configures a single BuildFromSpec / BuildFromSpecFile run.
type BuildOpts struct {
	Key, Pub, Out, Source, State string
	Seq                          int64
	TTL                          time.Duration
	// Schema is the manifest schema to build: 0 picks manifest.SchemaVersion
	// (with the patch record: cves, reboot, recovery), except for a bundle of
	// agent self-upgrades only, which is built as schema 1 so that the older
	// agents it upgrades can read it. 1 builds a schema 1 bundle for fleets
	// whose agents predate schema 2; the patch record is then left out.
	Schema int
}

// BuildResult reports what one build produced.
type BuildResult struct {
	Path, BundleID, SHA256 string
	Sequence               int64
	Packages               int
	// Per package_id: the payload SHA-256 and file base name in the bundle.
	PackageSHA256 map[string]string
	PackageFile   map[string]string
}

// BuildFromSpecFile reads o's spec (paths relative to the spec's directory)
// and builds the bundle. specPath is the spec.json to read.
func BuildFromSpecFile(o BuildOpts, specPath string) (BuildResult, error) {
	sb, err := os.ReadFile(specPath)
	if err != nil {
		return BuildResult{}, err
	}
	var spec []SpecPackage
	if err := json.Unmarshal(sb, &spec); err != nil {
		return BuildResult{}, fmt.Errorf("spec: %w", err)
	}
	return BuildFromSpec(o, spec, filepath.Dir(specPath))
}

// BuildFromSpec signs spec (paths relative to specDir) into o.Out. The
// sequence is reserved only once the manifest validates, right before
// signing.
func BuildFromSpec(o BuildOpts, spec []SpecPackage, specDir string) (BuildResult, error) {
	priv, err := OpenSigner(o.Key, o.Pub)
	if err != nil {
		return BuildResult{}, err
	}
	if o.Source == "" {
		o.Source = "acq-zone-1"
	}
	if o.TTL == 0 {
		o.TTL = 30 * 24 * time.Hour
	}
	now := time.Now().UTC().Truncate(time.Second)
	schema, err := buildSchema(o.Schema, spec)
	if err != nil {
		return BuildResult{}, err
	}
	m := manifest.Manifest{
		SchemaVersion: schema,
		BundleID:      "b-pending",
		Source:        o.Source,
		Sequence:      1, // placeholder until reserved
		KeyID:         priv.KeyID(),
		CreatedAt:     now,
		ExpiresAt:     now.Add(o.TTL),
	}
	res := BuildResult{PackageSHA256: map[string]string{}, PackageFile: map[string]string{}}
	files := map[string]string{}
	for _, sp := range spec {
		p := sp.Package
		path := sp.Path
		if !filepath.IsAbs(path) {
			path = filepath.Join(specDir, path)
		}
		size, sha, err := manifest.HashFile(path)
		if err != nil {
			return BuildResult{}, fmt.Errorf("%s: %w", p.PackageID, err)
		}
		p.File = manifest.FileRef{Name: "payload/" + filepath.Base(path), Size: size, SHA256: sha}
		if p.Supersedes == nil {
			p.Supersedes = []string{}
		}
		// Acquisition-host re-verification is intentionally NOT done here
		// (see the package/file note): keep the spec's vendor_signature when
		// it carries one, otherwise record "not_checked".
		if p.VendorSignature.Status == "" {
			p.VendorSignature = manifest.VendorSignature{Status: "not_checked", CheckedAt: now.Format(time.RFC3339)}
		}
		// The patch record is signed with the rest: what the source said,
		// else the kind's defaults (reboot unknown, the recovery the agent
		// can actually perform), so the approver never sees a blank.
		if schema == manifest.SchemaVersionLegacy {
			manifest.StripRecord(&p)
		} else {
			manifest.FillRecord(&p)
		}
		files[p.File.Name] = path
		res.PackageSHA256[p.PackageID] = sha
		res.PackageFile[p.PackageID] = filepath.Base(path)
		m.Packages = append(m.Packages, p)
	}
	if err := m.ValidateSchema(now); err != nil {
		return BuildResult{}, fmt.Errorf("manifest invalid: %w", err)
	}
	seq, err := ReserveSequence(o.State, o.Source, o.Seq)
	if err != nil {
		return BuildResult{}, err
	}
	m.Sequence = seq
	m.BundleID = fmt.Sprintf("b-%s-%04d", now.Format("20060102"), seq)
	if err := m.ValidateSchema(now); err != nil {
		return BuildResult{}, fmt.Errorf("manifest invalid: %w", err)
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return BuildResult{}, err
	}
	sig, err := priv.Sign(mb)
	if err != nil {
		return BuildResult{}, err
	}
	if err := manifest.WriteBundle(o.Out, mb, sig, files); err != nil {
		return BuildResult{}, err
	}
	_, bsha, err := manifest.HashFile(o.Out)
	if err != nil {
		return BuildResult{}, fmt.Errorf("hash %s: %w", o.Out, err)
	}
	res.Path, res.BundleID, res.SHA256, res.Sequence, res.Packages = o.Out, m.BundleID, bsha, seq, len(m.Packages)
	return res, nil
}

// buildSchema resolves BuildOpts.Schema for spec.
func buildSchema(want int, spec []SpecPackage) (int, error) {
	switch want {
	case manifest.SchemaVersionLegacy, manifest.SchemaVersion:
		return want, nil
	case 0:
	default:
		return 0, fmt.Errorf("schema must be %d or %d", manifest.SchemaVersionLegacy, manifest.SchemaVersion)
	}
	if len(spec) == 0 {
		return manifest.SchemaVersion, nil
	}
	for _, sp := range spec {
		if sp.Kind != "agent" {
			return manifest.SchemaVersion, nil
		}
	}
	// Agent self-upgrades only: the agents being upgraded may predate
	// schema 2 and would refuse the manifest, and with it the upgrade that
	// teaches them schema 2.
	return manifest.SchemaVersionLegacy, nil
}
