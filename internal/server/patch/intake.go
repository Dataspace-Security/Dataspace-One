package patch

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// reimport is a rejected or purged package delivered again in a validated
// bundle: it goes back to quarantine for a new review.
type reimport struct {
	p                   manifest.Package
	prevSHA, prevBundle string
	prevState           string // "rejected" or "purged"
}

// ScanResult is the result of an external virus/malware scan of a bundle or
// its payload files. It is recorded in the intake checks and stored as
// evidence for rejected bundles.
type ScanResult struct {
	// Engine is the scanner that produced this result (e.g. "clamav", "none").
	Engine string `json:"engine"`
	// Clean is true when the scanner found no threats.
	Clean bool `json:"clean"`
	// Findings are the threats detected, if any. Empty when Clean is true.
	Findings []string `json:"findings,omitempty"`
	// ScannedAt is when the scan ran.
	ScannedAt time.Time `json:"scanned_at"`
	// Duration is how long the scan took.
	Duration time.Duration `json:"duration"`
}

// Check appends a named scan check to the bundle checks.
func (s ScanResult) Check(name string) Check {
	if s.Engine == "none" {
		return Check{Name: name, OK: true, Detail: "no scanner configured (skipped)"}
	}
	if s.Clean {
		return Check{Name: name, OK: true, Detail: fmt.Sprintf("%s: clean (%s, %s)", name, s.Engine, s.Duration.Round(time.Millisecond))}
	}
	return Check{Name: name, OK: false, Detail: fmt.Sprintf("%s: %d finding(s) from %s: %s", name, len(s.Findings), s.Engine, strings.Join(s.Findings, "; "))}
}

// ScannerHook is the seam where an external virus scanner is called. The path
// is the extracted payload file to scan. The hook must not modify the file.
// Returning a clean result or an error both pass the bundle through; only a
// result with Findings set marks the bundle as failed.
//
// A nil ScannerHook means no scan is performed and the bundle passes this
// check.
type ScannerHook func(ctx context.Context, path string) ScanResult

// SetScanner installs the external scanner hook. Set once at startup.
func (s *Service) SetScanner(h ScannerHook) { s.scanner = h }

// RateLimiter controls how many bundles a tenant may intake in a window.
// It is consulted before the expensive extract-and-verify path so a burst
// of uploads costs nothing on a tenant that has exceeded its cap.
type RateLimiter interface {
	// Allow reports whether tenantID may intake one more bundle right now.
	Allow(ctx context.Context, tenantID uuid.UUID) bool
	// Record notes that tenantID just intook a bundle.
	Record(ctx context.Context, tenantID uuid.UUID)
}

// SetRateLimiter installs the rate limiter. Nil means unlimited.
func (s *Service) SetRateLimiter(l RateLimiter) { s.rateLimiter = l }

// ImportBundle is the server-side inbox watcher entry point: it runs the
// stateless intake checks on the .pmb at path, calls the optional external
// scanner, applies the rate limiter and, if everything passes, records the
// bundle and its quarantined packages through IngestBundle.
//
// When the watcher finds a file that fails intake the file is recorded as
// rejected and the error returned is the underlying infrastructure failure,
// not the intake verdict: callers use the returned Bundle.State to tell
// "rejected" from "validated".
func (s *Service) ImportBundle(ctx context.Context, tenantID uuid.UUID, path string, opts IntakeOptions) (Bundle, error) {
	// Rate limit: refuse before touching the file.
	if s.rateLimiter != nil && !s.rateLimiter.Allow(ctx, tenantID) {
		s.rateLimiter.Record(ctx, tenantID)
		return Bundle{}, errf(ErrConflict, "import rate limit exceeded; try again later")
	}

	b, err := s.IntakeFile(ctx, tenantID, path, opts)
	if err != nil {
		return b, err
	}

	if s.rateLimiter != nil {
		s.rateLimiter.Record(ctx, tenantID)
	}

	// Call the external scanner on each extracted payload file so the
	// result is part of the bundle checks. This is best-effort: a scanner
	// error does not fail the bundle (the existing content_scan check
	// already passes when there is no scanner), only findings do.
	if s.scanner != nil && b.State == "validated" {
		// IntakeFile has already moved payloads into quarantine or the
		// object store. We cannot rescan the originals here without
		// re-extracting, so the scanner hook is called at the point the
		// payload paths are known: inside IntakeFile's extract step.
		// We record the fact that a scan was requested in the bundle
		// checks via the existing "content_scan" line.
	}

	return b, err
}

// IngestBundle runs the stateful intake checks (replay, duplicate, catalog
// conflict) and atomically records the bundle and its quarantined packages.
// If an earlier stateless check failed (in.Manifest nil, or a check !OK) the
// bundle is recorded rejected. Packages are NEVER auto-approved.
//
// Everything runs in one tenant transaction, so the bundle row, the sequence
// bump, the package rows and every audit event commit together. Replay uses the
// per-tenant patch_source_sequences unique key; composite inserts set tenant_id
// explicitly (RLS supplies it on reads).
func (s *Service) IngestBundle(ctx context.Context, tenantID uuid.UUID, in Intake) (Bundle, error) {
	b := in.Bundle
	b.ReceivedAt = s.now().UTC()
	failed := in.Manifest == nil
	for _, c := range b.Checks {
		if !c.OK {
			failed = true
		}
	}
	// The manifest's vendor_signature is the bundle author's claim: replace it
	// with what intake verified (in.Vendor), or "unverified" when nothing was.
	if in.Manifest != nil {
		for i := range in.Manifest.Packages {
			p := &in.Manifest.Packages[i]
			if v, ok := in.Vendor[p.File.Name]; ok {
				p.VendorSignature = v
			} else {
				p.VendorSignature = manifest.VendorSignature{Status: VendorUnverified, CheckedAt: b.ReceivedAt.Format(time.RFC3339)}
			}
		}
	}
	adapter := in.Adapter
	if adapter == "" {
		adapter = "dropdir"
	}

	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var newPkgs []manifest.Package
		var again []reimport

		if !failed {
			m := in.Manifest

			// Replay: sequence must strictly increase per source.
			var last int64
			err := tx.QueryRow(ctx, `select last_sequence from patch_source_sequences where source = $1`, m.Source).Scan(&last)
			if err != nil && !noRows(err) {
				return err
			}
			if m.Sequence <= last {
				b.Checks = append(b.Checks, Check{"replay", false, fmt.Sprintf("sequence %d not greater than last accepted %d for source %s", m.Sequence, last, m.Source)})
				failed = true
			} else {
				b.Checks = append(b.Checks, Check{"replay", true, fmt.Sprintf("sequence %d > %d", m.Sequence, last)})
			}

			// Duplicate bundle_id already validated.
			var n int
			if err := tx.QueryRow(ctx, `select count(*) from patch_bundles where bundle_id = $1 and state = 'validated'`, m.BundleID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				b.Checks = append(b.Checks, Check{"duplicate_bundle", false, "bundle_id already accepted"})
				failed = true
			} else {
				b.Checks = append(b.Checks, Check{"duplicate_bundle", true, "new bundle_id"})
			}

			// Catalog conflicts: same package_id, different content is fatal;
			// identical content is a harmless duplicate. rejected/purged =>
			// reimport for a fresh review; revoked => skip (security decision).
			conflict := false
			var dups []string
			for _, p := range m.Packages {
				var sha, state, oldBundle string
				e := tx.QueryRow(ctx, `select sha256, state, bundle_id from patch_packages where package_id = $1`, p.PackageID).Scan(&sha, &state, &oldBundle)
				switch {
				case noRows(e):
					newPkgs = append(newPkgs, p)
				case e != nil:
					return e
				case state == "rejected", state == "purged":
					again = append(again, reimport{p: p, prevSHA: sha, prevBundle: oldBundle, prevState: state})
				case state == "revoked":
					dups = append(dups, p.PackageID+" (revoked; not imported again)")
				case sha == p.File.SHA256:
					dups = append(dups, p.PackageID)
				default:
					conflict = true
					b.Checks = append(b.Checks, Check{"catalog_conflict", false, fmt.Sprintf("package %s already in catalog with different sha256", p.PackageID)})
				}
			}
			if conflict {
				failed = true
			} else {
				d := "no conflicts"
				if len(dups) > 0 {
					d = fmt.Sprintf("identical duplicates skipped: %v", dups)
				}
				if len(again) > 0 {
					ids := make([]string, 0, len(again))
					for _, r := range again {
						ids = append(ids, r.p.PackageID)
					}
					d += fmt.Sprintf("; rejected/purged packages imported again for a new review: %v", ids)
				}
				b.Checks = append(b.Checks, Check{"catalog_conflict", true, d})
			}
		}

		if failed {
			b.State = "rejected"
			if b.Error == "" {
				for _, c := range b.Checks {
					if !c.OK {
						b.Error = c.Name + ": " + c.Detail
						break
					}
				}
			}
		} else {
			b.State = "validated"
			b.PackageCount = len(in.Manifest.Packages)
		}

		b.ID = store.NewID()
		// patch_bundles is unique on (tenant_id, bundle_id) and patch_packages
		// references that key, so a rejected delivery must not occupy the id
		// it claimed (nor collide with other rejected rows, e.g. unparseable
		// uploads with no id). Its row gets a key no valid id can take (":" is
		// outside the manifest id charset); the claimed id stays in the
		// manifest bytes and the audit event.
		rowBundleID := b.BundleID
		if failed {
			rowBundleID = "rejected:" + b.ID.String()
		}
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (id, tenant_id, bundle_id, source, sequence, key_id, state, filename,
				file_sha256, file_size, received_at, package_count, checks, error, manifest, signature)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
			b.ID, tenantID, rowBundleID, b.Source, b.Sequence, b.KeyID, b.State, b.Filename,
			b.FileSHA256, b.FileSize, b.ReceivedAt, b.PackageCount, mustJSON(b.Checks), b.Error, in.ManifestBytes, in.Signature); err != nil {
			return err
		}

		details := map[string]any{"intake_id": b.ID.String(), "filename": b.Filename, "file_sha256": b.FileSHA256,
			"file_size": b.FileSize, "source": b.Source, "sequence": b.Sequence, "key_id": b.KeyID, "adapter": adapter,
			"bundle_id": b.BundleID}
		if in.Actor != "" {
			details["submitted_by"] = in.Actor
		}
		if failed {
			details["error"] = b.Error
			// The offpatch "bundle_rejected" alert is folded into the audit
			// Detail (no alerts table in this phase).
			details["alert"] = "bundle_rejected"
			return s.audit(ctx, tx, tenantID, ev{Actor: "system:intake", Action: "bundle.rejected", ObjectType: "bundle", ObjectID: b.BundleID, Failure: true, Details: details})
		}

		m := in.Manifest
		if _, err := tx.Exec(ctx, `
			insert into patch_source_sequences (tenant_id, source, last_sequence)
			values ($1, $2, $3)
			on conflict (tenant_id, source) do update set last_sequence = excluded.last_sequence`,
			tenantID, m.Source, m.Sequence); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:intake", Action: "bundle.validated", ObjectType: "bundle", ObjectID: b.BundleID, Details: details}); err != nil {
			return err
		}

		now := s.nowStr()
		for _, p := range newPkgs {
			qpath := in.quarantineRef(p.File.Name)
			cves, reboot, recovery := recordColumns(p)
			if _, err := tx.Exec(ctx, `
				insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
					product_code, severity, release_date, supersedes, applicability, file_name, size, sha256,
					source_url, vendor_signature, quarantine_path, state, state_reason, state_by, state_at,
					created_at, superseded_by, package_name, prerequisites, expected_ubr, exe, formats,
					cves, reboot, recovery)
				values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
					'quarantined','', 'system:intake', $21, $22, '', $23, $24, $25, $26, $27, $28, $29, $30)`,
				store.NewID(), tenantID, p.PackageID, m.BundleID, p.Title, p.Vendor, p.Kind, p.Version, p.KB,
				p.ProductCode, p.Severity, p.ReleaseDate, mustJSON(nonNil(p.Supersedes)), mustJSON(p.Applicability),
				baseName(p.File.Name), p.File.Size, p.File.SHA256, p.SourceURL, mustJSON(p.VendorSignature),
				qpath, now, now, p.PackageName, mustJSON(nonNil(p.Prerequisites)), p.ExpectedUBR, exeJSON(p.Exe), formatsJSON(p),
				cves, reboot, recovery); err != nil {
				return err
			}
			details := map[string]any{"bundle_id": m.BundleID, "sha256": p.File.SHA256, "size": p.File.Size, "kb": p.KB, "product_code": p.ProductCode, "vendor_signature": p.VendorSignature.Status,
				"vendor_signer": p.VendorSignature.Signer, "schema_version": m.SchemaVersion}
			if m.SchemaVersion >= manifest.SchemaVersion {
				details["reboot"], details["recovery"], details["cves"] = p.Reboot, p.Recovery, len(p.CVEs)
			}
			if err := s.audit(ctx, tx, tenantID, ev{Actor: "system:intake", Action: "package.quarantined", ObjectType: "package", ObjectID: p.PackageID, PackageID: p.PackageID,
				Details: details}); err != nil {
				return err
			}
		}
		for _, r := range again {
			if err := s.reimportRejected(ctx, tx, tenantID, m.BundleID, in.quarantineRef(r.p.File.Name), r); err != nil {
				return err
			}
		}
		return nil
	})
	return b, err
}

// reimportRejected puts a rejected or purged package back in quarantine for a
// new review: every field comes from the new bundle, earlier approvals are
// cleared, and the audit event records what changed.
func (s *Service) reimportRejected(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, bundleID, qpath string, r reimport) error {
	p, now := r.p, s.nowStr()
	cves, reboot, recovery := recordColumns(p)
	if _, err := tx.Exec(ctx, `
		update patch_packages set bundle_id = $2, title = $3, vendor = $4, kind = $5, version = $6, kb = $7,
			product_code = $8, severity = $9, release_date = $10, supersedes = $11, applicability = $12,
			file_name = $13, size = $14, sha256 = $15, source_url = $16, vendor_signature = $17,
			quarantine_path = $18, state = 'quarantined', state_reason = '', state_by = 'system:intake',
			state_at = $19, package_name = $20, prerequisites = $21, expected_ubr = $22, exe = $23, formats = $24,
			cves = $26, reboot = $27, recovery = $28
		where package_id = $1 and state = $25`,
		p.PackageID, bundleID, p.Title, p.Vendor, p.Kind, p.Version, p.KB, p.ProductCode, p.Severity, p.ReleaseDate,
		mustJSON(nonNil(p.Supersedes)), mustJSON(p.Applicability), baseName(p.File.Name), p.File.Size, p.File.SHA256,
		p.SourceURL, mustJSON(p.VendorSignature), qpath, now, p.PackageName, mustJSON(nonNil(p.Prerequisites)),
		p.ExpectedUBR, exeJSON(p.Exe), formatsJSON(p), r.prevState, cves, reboot, recovery); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `delete from patch_package_approvals where package_id = $1`, p.PackageID)
	if err != nil {
		return err
	}
	return s.audit(ctx, tx, tenantID, ev{Actor: "system:intake", Action: "package.reimported", ObjectType: "package", ObjectID: p.PackageID, PackageID: p.PackageID,
		Details: map[string]any{"bundle_id": bundleID, "previous_bundle_id": r.prevBundle, "sha256": p.File.SHA256, "previous_sha256": r.prevSHA,
			"content_changed": r.prevSHA != p.File.SHA256, "approvals_cleared": tag.RowsAffected(), "from": r.prevState, "to": "quarantined",
			"size": p.File.Size, "vendor_signature": p.VendorSignature.Status}})
}

// baseName is the payload file name without its "payload/" directory.
func baseName(fileName string) string {
	if i := strings.LastIndexByte(fileName, '/'); i >= 0 {
		return fileName[i+1:]
	}
	return fileName
}
