package patch

// IntakeFile is the live, untagged intake path: one uploaded .pmb bundle is
// checked in the order the legacy file-watching intake used
// (internal/patch/intake, still behind dssone_patch_legacy), using only the
// untagged libraries:
//
//	size -> structure (manifest.ExtractSafe into a local scratch dir)
//	-> manifest_parse -> manifest_schema -> trusted_key -> key_status
//	-> source_authorized -> signature (Ed25519 over the exact manifest bytes)
//	-> payload_hashes -> vendor_signature (vendorsig.go) -> IngestBundle
//	(replay, duplicate, catalog conflict; quarantine rows, audit).
//
// The scratch directory (-patch-quarantine-dir) is never served. With an
// object store configured, every payload is put under the tenant-confined
// quarantine class (repo.QuarantinePut) before the rows are written, so the
// replica that approves need not be the one that received the upload; the
// local scratch copy is then removed. Packages are never auto-approved.

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/repo"
	"github.com/google/uuid"
)

// IntakeOptions describe one IntakeFile call.
type IntakeOptions struct {
	// Filename is the name the bundle was submitted under (recorded on the
	// bundle); default the base name of the path.
	Filename string
	// TrustedKeys are accepted in addition to the tenant's registered keys.
	TrustedKeys []IntakeKey
	// Actor and Adapter are recorded in the bundle audit event.
	Actor   string
	Adapter string
}

// IntakeFile validates the bundle at path and records it for tenantID. A
// bundle that fails a check is recorded rejected with its checks (the returned
// Bundle says why); err is only for infrastructure failures. The file at path
// is not modified or removed.
func (s *Service) IntakeFile(ctx context.Context, tenantID uuid.UUID, path string, opts IntakeOptions) (Bundle, error) {
	size, sha, err := manifest.HashFile(path)
	if err != nil {
		return Bundle{}, err
	}
	name := opts.Filename
	if name == "" {
		name = filepath.Base(path)
	}
	b := Bundle{Filename: name, FileSHA256: sha, FileSize: size, Checks: []Check{}}
	in := Intake{Adapter: opts.Adapter, Actor: opts.Actor}

	// Unique per attempt: the same bundle submitted twice in one second must
	// not share (and, on rejection, delete) the other's quarantine.
	attempt := fmt.Sprintf("%s-%s-%s", s.now().UTC().Format("20060102T150405"), sha[:12], strings.ReplaceAll(uuid.NewString(), "-", "")[:12])
	qdir := filepath.Join(s.quarantineDir, tenantID.String(), attempt)
	rp := s.repoFor(tenantID)
	var putKeys []string
	discard := func() {
		for _, k := range putKeys {
			if err := rp.QuarantineDelete(context.WithoutCancel(ctx), k); err != nil {
				slog.Default().Warn("patch: quarantine object of a failed intake not removed", "key", k, "err", err)
			}
		}
		os.RemoveAll(qdir)
	}
	check := func(name string, ok bool, f string, a ...any) bool {
		b.Checks = append(b.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(f, a...)})
		return ok
	}
	reject := func() (Bundle, error) {
		discard()
		if err := ctx.Err(); err != nil {
			// Cancelled (client gone, shutting down): not a verdict.
			return Bundle{}, err
		}
		in.Bundle, in.Manifest = b, nil
		return s.IngestBundle(ctx, tenantID, in)
	}

	if !check("size", size <= s.maxBundleBytes, "%d bytes (limit %d)", size, s.maxBundleBytes) {
		return reject()
	}
	ex, err := manifest.ExtractSafe(path, qdir, manifest.Limits{MaxFiles: manifest.MaxPackages, MaxFileBytes: s.maxBundleBytes, MaxTotal: s.maxBundleBytes})
	if !check("structure", err == nil, "%s", errText(err, "tar layout ok")) {
		return reject()
	}
	in.ManifestBytes, in.Signature = ex.ManifestBytes, ex.Signature
	m, err := manifest.Parse(ex.ManifestBytes)
	if !check("manifest_parse", err == nil, "%s", errText(err, "strict JSON ok")) {
		return reject()
	}
	b.BundleID, b.Source, b.Sequence, b.KeyID = m.BundleID, m.Source, m.Sequence, m.KeyID
	err = m.ValidateSchema(s.now())
	if !check("manifest_schema", err == nil, "%s", errText(err, "schema v1 ok")) {
		return reject()
	}
	key, found, err := s.lookupIntakeKey(ctx, tenantID, m.KeyID, opts.TrustedKeys)
	if err != nil {
		discard()
		return Bundle{}, err
	}
	if !check("trusted_key", found, "key_id %s %s", m.KeyID, map[bool]string{true: "trusted", false: "NOT trusted"}[found]) {
		return reject()
	}
	if !check("key_status", !key.retired, "key %s %s", m.KeyID, map[bool]string{true: "is retired: no new bundles accepted", false: "active"}[key.retired]) {
		return reject()
	}
	if !check("source_authorized", key.allows(m.Source), "source %s for key %s", m.Source, m.KeyID) {
		return reject()
	}
	err = manifest.Verify(key.pub, ex.ManifestBytes, ex.Signature)
	if !check("signature", err == nil, "%s", errText(err, "Ed25519 signature valid")) {
		return reject()
	}

	// Every manifest file present with the right size and hash, and nothing else.
	want := map[string]bool{}
	var problems []string
	for _, p := range m.Packages {
		want[p.File.Name] = true
		f, ok := ex.Files[p.File.Name]
		switch {
		case !ok:
			problems = append(problems, p.File.Name+" missing")
		case f.Size != p.File.Size:
			problems = append(problems, fmt.Sprintf("%s size %d != %d", p.File.Name, f.Size, p.File.Size))
		case f.SHA256 != p.File.SHA256:
			problems = append(problems, fmt.Sprintf("%s sha256 mismatch", p.File.Name))
		}
	}
	for fname := range ex.Files {
		if !want[fname] {
			problems = append(problems, fname+" not in manifest")
		}
	}
	if !check("payload_hashes", len(problems) == 0, "%s", strings.Join(append(problems, fmt.Sprintf("%d file(s) checked", len(ex.Files))), "; ")) {
		return reject()
	}

	// Vendor signatures: verified here, per payload file; the result replaces
	// the manifest's claim (IngestBundle applies in.Vendor).
	in.Vendor = map[string]manifest.VendorSignature{}
	var lines []string
	refused := false
	for _, p := range m.Packages {
		if _, done := in.Vendor[p.File.Name]; done {
			continue
		}
		vs, why := s.vendor.check(ex.Files[p.File.Name].Path, p)
		in.Vendor[p.File.Name] = vs
		signer := ""
		if vs.Signer != "" {
			signer = " signer " + vs.Signer
		}
		lines = append(lines, fmt.Sprintf("%s: %s%s (%s)", p.PackageID, vs.Status, signer, why))
		if s.vendor.Rejects(vs.Status) {
			refused = true
		}
	}
	if s.vendor.RequireValid {
		lines = append(lines, "invalid or unsigned payloads are refused")
	}
	if !check("vendor_signature", !refused, "%s", strings.Join(lines, "; ")) {
		return reject()
	}
	check("content_scan", true, "no scanner configured (skipped)")

	if err := ctx.Err(); err != nil {
		discard()
		return Bundle{}, err
	}
	if rp != nil {
		in.QuarantineKeys = map[string]string{}
		for fname, f := range ex.Files {
			k, err := repo.QuarantineKey(attempt, baseName(fname))
			if err == nil {
				err = rp.QuarantinePut(ctx, k, f.Path)
			}
			if err != nil {
				discard()
				return Bundle{}, fmt.Errorf("quarantine %s: %w", fname, err)
			}
			putKeys = append(putKeys, k)
			in.QuarantineKeys[fname] = k
		}
	}
	in.Bundle, in.Manifest, in.QuarantineDir = b, m, qdir
	res, err := s.IngestBundle(ctx, tenantID, in)
	if err != nil || res.State != "validated" {
		discard()
		return res, err
	}
	if rp != nil {
		// The quarantine objects hold the payloads now; the scratch copy goes.
		os.RemoveAll(qdir)
	}
	return res, nil
}

func errText(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}
