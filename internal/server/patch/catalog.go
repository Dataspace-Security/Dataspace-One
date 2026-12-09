package patch

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/repo"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// packageCols lists the patch_packages columns in scan order.
const packageCols = `id, package_id, bundle_id, title, vendor, kind, version, kb, product_code, severity, release_date,
	supersedes, applicability, file_name, size, sha256, source_url, vendor_signature, quarantine_path,
	state, state_reason, state_by, state_at, created_at, superseded_by, package_name, prerequisites, expected_ubr, exe, formats,
	classification, cves, reboot, recovery`

// recordColumns are the patch record values for the cves, reboot and
// recovery columns (0460): the signed manifest's, or the "not declared"
// defaults for a schema 1 package.
func recordColumns(p manifest.Package) (cves []byte, reboot, recovery string) {
	cves = mustJSON(nonNil(manifest.NormalizeCVEs(p.CVEs)))
	if p.Recovery != nil {
		recovery = string(mustJSON(p.Recovery))
	}
	return cves, p.Reboot, recovery
}

// packageFormats is the formats column: the manifest's app-format blocks.
type packageFormats struct {
	Archive     *manifest.Archive        `json:"archive,omitempty"`
	Portable    *manifest.Portable       `json:"portable,omitempty"`
	Msix        *manifest.Msix           `json:"msix,omitempty"`
	UpgradeCode string                   `json:"upgrade_code,omitempty"`
	Driver      *manifest.Driver         `json:"driver,omitempty"`
	Firmware    *manifest.Firmware       `json:"firmware,omitempty"`
	Feature     *manifest.FeatureUpgrade `json:"feature,omitempty"`
	Repair      *manifest.AppRepair      `json:"repair,omitempty"`
	Native      *manifest.Native         `json:"native,omitempty"`
}

func formatsJSON(p manifest.Package) string {
	f := packageFormats{
		Archive: p.Archive, Portable: p.Portable, Msix: p.Msix, UpgradeCode: p.UpgradeCode,
		Driver: p.Driver, Firmware: p.Firmware, Feature: p.Feature, Repair: p.Repair, Native: p.Native,
	}
	if f.Archive == nil && f.Portable == nil && f.Msix == nil && f.UpgradeCode == "" &&
		f.Driver == nil && f.Firmware == nil && f.Feature == nil && f.Repair == nil && f.Native == nil {
		return ""
	}
	return string(mustJSON(f))
}

func exeJSON(e *manifest.ExeInstall) string {
	if e == nil {
		return ""
	}
	return string(mustJSON(e))
}

func scanPackage(sc interface{ Scan(...any) error }) (Package, error) {
	var p Package
	var sup, app, vs, prq, exe, formats, cves, recovery string
	err := sc.Scan(&p.ID, &p.PackageID, &p.BundleID, &p.Title, &p.Vendor, &p.Kind, &p.Version, &p.KB, &p.ProductCode,
		&p.Severity, &p.ReleaseDate, &sup, &app, &p.FileName, &p.Size, &p.SHA256, &p.SourceURL, &vs, &p.QuarantinePath,
		&p.State, &p.StateReason, &p.StateBy, &p.StateAt, &p.CreatedAt, &p.SupersededBy, &p.PackageName, &prq,
		&p.ExpectedUBR, &exe, &formats, &p.Classification, &cves, &p.Reboot, &recovery)
	if err != nil {
		return p, err
	}
	p.ClassificationSet = p.Classification != ""
	if !p.ClassificationSet {
		p.Classification = deriveClassification(p)
	}
	if strings.EqualFold(p.Kind, "configuration") {
		p.Classification = ClassConfiguration
	}
	if formats != "" {
		var f packageFormats
		if json.Unmarshal([]byte(formats), &f) == nil {
			p.Archive, p.Portable, p.Msix = f.Archive, f.Portable, f.Msix
			p.UpgradeCode = f.UpgradeCode
			p.Driver, p.Firmware, p.Feature, p.Repair = f.Driver, f.Firmware, f.Feature, f.Repair
			p.Native = f.Native
		}
	}
	if exe != "" {
		p.Exe = &manifest.ExeInstall{}
		if json.Unmarshal([]byte(exe), p.Exe) != nil {
			p.Exe = nil
		}
	}
	json.Unmarshal([]byte(sup), &p.Supersedes)
	json.Unmarshal([]byte(app), &p.Applicability)
	json.Unmarshal([]byte(vs), &p.VendorSignature)
	p.Supersedes = nonNil(p.Supersedes)
	json.Unmarshal([]byte(prq), &p.Prerequisites)
	p.Prerequisites = nonNil(p.Prerequisites)
	fillRecord(&p, cves, recovery)
	p.RollbackUnsupported = RollbackUnsupported(p)
	return p, nil
}

// fillRecord sets the patch record fields of a scanned package: the signed
// values when the bundle declared them, otherwise reboot "unknown" and the
// recovery the agent can perform, marked as not declared (Rule 6: the
// approver is told it was not declared rather than shown a guess as fact).
func fillRecord(p *Package, cves, recovery string) {
	_ = json.Unmarshal([]byte(cves), &p.CVEs)
	p.CVEs = nonNil(p.CVEs)
	if p.Reboot == "" {
		p.Reboot = manifest.RebootUnknown
	}
	var declared manifest.Recovery
	if recovery != "" && json.Unmarshal([]byte(recovery), &declared) == nil && declared.Method != "" {
		p.Recovery, p.RecoveryDeclared = declared, true
		return
	}
	mp := manifest.Package{Kind: p.Kind, Exe: p.Exe, Portable: p.Portable, Msix: p.Msix, Firmware: p.Firmware, Native: p.Native}
	p.Recovery = manifest.DefaultRecovery(&mp)
	if p.Recovery.Method == manifest.RecoveryUninstall {
		if why := RollbackUnsupported(*p); why != "" {
			// The server knows more than the kind (no KB, no product
			// code): never present an uninstall it would refuse.
			p.Recovery = manifest.Recovery{Method: manifest.RecoveryNone, Limitations: "Rollback is not possible: " + why + "."}
		}
	}
}

// getPackage loads one package (no approvals filled) inside the caller's tx.
// No tenant predicate: RLS scopes it to the bound tenant.
func getPackage(ctx context.Context, tx pgx.Tx, id string) (Package, error) {
	p, err := scanPackage(tx.QueryRow(ctx, `select `+packageCols+` from patch_packages where package_id = $1`, id))
	if noRows(err) {
		return p, errf(ErrNotFound, "package %s", id)
	}
	return p, err
}

// loadApprovals returns approvals by package (all when id is "").
func loadApprovals(ctx context.Context, tx pgx.Tx, id string) (map[string][]Approval, error) {
	q := `select package_id, approver, reason, at from patch_package_approvals`
	var args []any
	if id != "" {
		q += ` where package_id = $1`
		args = append(args, id)
	}
	rows, err := tx.Query(ctx, q+` order by at`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Approval{}
	for rows.Next() {
		var pid string
		var a Approval
		var at time.Time // patch_package_approvals.at is timestamptz, not the text-timestamp the other patch_* columns use
		if err := rows.Scan(&pid, &a.By, &a.Reason, &at); err != nil {
			return nil, err
		}
		a.At = at.UTC().Format(time.RFC3339Nano)
		out[pid] = append(out[pid], a)
	}
	return out, rows.Err()
}

// loadPackage loads one package with its approvals and required-approvals.
func (s *Service) loadPackage(ctx context.Context, tx pgx.Tx, id string) (Package, error) {
	p, err := getPackage(ctx, tx, id)
	if err != nil {
		return p, err
	}
	ap, err := loadApprovals(ctx, tx, id)
	if err != nil {
		return p, err
	}
	p.Approvals = ap[id]
	if p.Approvals == nil {
		p.Approvals = []Approval{}
	}
	pol, err := s.effectivePolicyTx(ctx, tx)
	if err != nil {
		return p, err
	}
	p.ApprovalsRequired = pol.required(p.Severity)
	return p, nil
}

// GetPackage returns one package with its approvals.
func (s *Service) GetPackage(ctx context.Context, tenantID uuid.UUID, id string) (Package, error) {
	var out Package
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = s.loadPackage(ctx, tx, id)
		return err
	})
	return out, err
}

// ListPackages returns the catalog, optionally filtered by state.
func (s *Service) ListPackages(ctx context.Context, tenantID uuid.UUID, state string) ([]Package, error) {
	out := []Package{}
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		q := `select ` + packageCols + ` from patch_packages`
		var args []any
		if state != "" {
			q += ` where state = $1`
			args = append(args, state)
		}
		q += ` order by created_at desc, package_id`
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		pkgs := []Package{}
		for rows.Next() {
			p, err := scanPackage(rows)
			if err != nil {
				rows.Close()
				return err
			}
			pkgs = append(pkgs, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		ap, err := loadApprovals(ctx, tx, "")
		if err != nil {
			return err
		}
		pol, err := s.effectivePolicyTx(ctx, tx)
		if err != nil {
			return err
		}
		for i := range pkgs {
			pkgs[i].Approvals = ap[pkgs[i].PackageID]
			if pkgs[i].Approvals == nil {
				pkgs[i].Approvals = []Approval{}
			}
			pkgs[i].ApprovalsRequired = pol.required(pkgs[i].Severity)
		}
		out = pkgs
		return nil
	})
	return out, err
}

func approvedBy(p Package, actor string) bool {
	for _, a := range p.Approvals {
		if a.By == actor {
			return true
		}
	}
	return false
}

// SetPackageState applies approve/reject/revoke.
//
// For the approval that completes the policy, publish runs BEFORE the
// transaction (copying and hashing a large file must not hold a connection);
// it is content-addressed and idempotent, so publishing then losing a race is
// harmless. The database only says "approved" once the content is in the
// repository. Revoke cancels every pending/active/paused install deployment of
// the package (rollbacks keep running: removing bad content is often why it was
// revoked). Every step audits in the same transaction (db.AppendAuditTx).
func (s *Service) SetPackageState(ctx context.Context, tenantID uuid.UUID, actor, id, action, reason string, publish func(Package) error) (Package, error) {
	if err := requireReason(reason); err != nil {
		return Package{}, err
	}
	var from, to string
	switch action {
	case "approve":
		from, to = "quarantined", "approved"
	case "reject":
		from, to = "quarantined", "rejected"
	case "revoke":
		from, to = "approved", "revoked"
	default:
		return Package{}, errf(ErrInvalid, "unknown action %s", action)
	}

	// Pre-transaction publish for the completing approval.
	published := false
	if action == "approve" && publish != nil {
		if p, err := s.GetPackage(ctx, tenantID, id); err == nil &&
			p.State == from && !approvedBy(p, actor) && len(p.Approvals)+1 >= p.ApprovalsRequired {
			if err := refuseCatalogue(p); err != nil {
				return Package{}, err
			}
			if err := publish(p); err != nil {
				return Package{}, fmt.Errorf("publish to repository: %w", err)
			}
			published = true
		}
	}

	var out Package
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.State != from {
			return errf(ErrConflict, "package is %s; %s requires %s", p.State, action, from)
		}
		if action == "approve" {
			if err := refuseCatalogue(p); err != nil {
				return err
			}
			if approvedBy(p, actor) {
				return errf(ErrConflict, "%s already approved this package; a different approver is required", actor)
			}
			if _, err := tx.Exec(ctx, `
				insert into patch_package_approvals (tenant_id, package_id, approver, reason, at)
				values ($1, $2, $3, $4, now())`, tenantID, id, actor, reason); err != nil {
				return err
			}
			have := len(p.Approvals) + 1
			if have < p.ApprovalsRequired {
				if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.approval_recorded", ObjectType: "package", ObjectID: id, PackageID: id,
					Details: map[string]any{"reason": reason, "approvals": have, "required": p.ApprovalsRequired, "severity": p.Severity,
						"recovery": p.Recovery.Method, "recovery_declared": p.RecoveryDeclared, "reboot": p.Reboot}}); err != nil {
					return err
				}
				out, err = s.loadPackage(ctx, tx, id)
				return err
			}
			if publish != nil && !published {
				// Another approval landed between the pre-check and here, so this
				// one now completes the policy unpublished.
				return errf(ErrConflict, "approvals changed while publishing; retry the approval")
			}
		}
		if _, err := tx.Exec(ctx, `
			update patch_packages set state = $2, state_reason = $3, state_by = $4, state_at = $5
			where package_id = $1`, id, to, reason, actor, s.nowStr()); err != nil {
			return err
		}
		details := map[string]any{"from": from, "to": to, "reason": reason, "sha256": p.SHA256}
		if action == "approve" {
			// What the approver was shown (Rule 6): the recovery, whether the
			// bundle declared it, and the reboot requirement.
			details["recovery"], details["recovery_declared"], details["reboot"] = p.Recovery.Method, p.RecoveryDeclared, p.Reboot
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package." + to, ObjectType: "package", ObjectID: id, PackageID: id,
			Details: details}); err != nil {
			return err
		}
		if action == "revoke" {
			if err := s.cancelInstallsForRevoke(ctx, tx, tenantID, actor, id, reason); err != nil {
				return err
			}
		}
		out, err = s.loadPackage(ctx, tx, id)
		return err
	})
	if err == nil && out.State == "approved" && published {
		// The content is in the repository now; its quarantine object is
		// not needed (a package sharing the payload publishes by sha).
		if derr := s.dropQuarantined(ctx, tenantID, out.QuarantinePath); derr != nil {
			slog.Default().Warn("patch: approved package's quarantine object not removed", "package_id", id, "err", derr)
		}
	}
	return out, err
}

// cancelInstallsForRevoke cancels pending/active/paused install deployments of
// a revoked package. Rollbacks are left running on purpose.
func (s *Service) cancelInstallsForRevoke(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, actor, packageID, reason string) error {
	rows, err := tx.Query(ctx, `
		select deployment_id from patch_deployments
		where package_id = $1 and state in ('pending_approval','active','paused') and operation = 'install'`, packageID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, d := range ids {
		if _, err := tx.Exec(ctx, `
			update patch_deployments set state = 'cancelled', state_reason = $2, updated_at = $3
			where deployment_id = $1`, d, "package revoked: "+reason, s.nowStr()); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "deployment.cancelled", ObjectType: "deployment", ObjectID: d, PackageID: packageID,
			Details: map[string]any{"reason": "package revoked: " + reason}}); err != nil {
			return err
		}
	}
	return nil
}

// PurgePackage permanently removes a superseded or revoked package from the
// catalog (marks it "purged", moves the file to a .purged prefix, and audits).
// The package must not be referenced by any active/paused deployment and must
// not be listed as a prerequisite by any other package.
func (s *Service) PurgePackage(ctx context.Context, tenantID uuid.UUID, actor, id, reason string) (Package, error) {
	if err := requireReason(reason); err != nil {
		return Package{}, err
	}
	var out Package
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		p, err := s.loadPackage(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.State != "superseded" && p.State != "revoked" {
			return errf(ErrConflict, "package is %s; only superseded or revoked packages can be purged", p.State)
		}

		// Guard: no active or paused deployment may reference this package.
		var depCount int
		if err := tx.QueryRow(ctx, `
			select count(*) from patch_deployments
			where package_id = $1 and state in ('active','paused')`, id).Scan(&depCount); err != nil {
			return err
		}
		if depCount > 0 {
			return errf(ErrConflict, "package is referenced by %d active or paused deployment(s)", depCount)
		}

		// Guard: no other package may list this one as a prerequisite.
		var prereqCount int
		if err := tx.QueryRow(ctx, `
			select count(*) from patch_packages
			where prerequisites @> $1 and package_id <> $2`, fmt.Sprintf(`["%s"]`, id), id).Scan(&prereqCount); err != nil {
			return err
		}
		if prereqCount > 0 {
			return errf(ErrConflict, "package is listed as a prerequisite by %d other package(s)", prereqCount)
		}

		now := s.nowStr()
		if _, err := tx.Exec(ctx, `
			update patch_packages set state = 'purged', state_reason = $2, state_by = $3, state_at = $4
			where package_id = $1`, id, reason, actor, now); err != nil {
			return err
		}
		if err := s.audit(ctx, tx, tenantID, ev{Actor: actor, Action: "package.purged", ObjectType: "package", ObjectID: id, PackageID: id,
			Details: map[string]any{"from": p.State, "to": "purged", "reason": reason, "sha256": p.SHA256, "file_name": p.FileName}}); err != nil {
			return err
		}
		p.State, p.StateReason, p.StateBy, p.StateAt = "purged", reason, actor, now
		out = p
		return nil
	})
	if err != nil {
		return Package{}, err
	}

	// Move the content to a .purged prefix for evidence retention rather than
	// deleting it. For quarantine objects, the same logic applies via the repo.
	if repo.IsQuarantineKey(out.QuarantinePath) {
		if rErr := s.moveQuarantineToPurged(ctx, tenantID, out.QuarantinePath); rErr != nil {
			return out, fmt.Errorf("catalog entry purged, but moving quarantine object to .purged failed: %w", rErr)
		}
	} else if out.QuarantinePath != "" {
		purgedPath := out.QuarantinePath + ".purged"
		if mvErr := os.Rename(out.QuarantinePath, purgedPath); mvErr != nil && !os.IsNotExist(mvErr) {
			return out, fmt.Errorf("catalog entry purged, but renaming its file to .purged failed: %w", mvErr)
		}
	}
	return out, nil
}

// moveQuarantineToPurged moves a quarantine object to a .purged/ key via the
// repo layer, so the content remains on the object store for evidence after the
// catalog entry is purged.
func (s *Service) moveQuarantineToPurged(ctx context.Context, tenantID uuid.UUID, oldKey string) error {
	r, err := s.repoForChecked(ctx, tenantID)
	if err != nil || r == nil {
		return err
	}
	return r.QuarantineMove(ctx, oldKey, s.QuarantineDir())
}

// SignedManifest returns the original signed bytes of the bundle that delivered
// packageID, for end-to-end verification on the endpoint.
func (s *Service) SignedManifest(ctx context.Context, tenantID uuid.UUID, packageID string) (manifestBytes []byte, sig, keyID string, err error) {
	err = s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		e := tx.QueryRow(ctx, `
			select b.manifest, b.signature, b.key_id
			from patch_packages p join patch_bundles b on b.bundle_id = p.bundle_id and b.state = 'validated'
			where p.package_id = $1`, packageID).Scan(&manifestBytes, &sig, &keyID)
		if noRows(e) {
			return errf(ErrNotFound, "package %s", packageID)
		}
		return e
	})
	return
}
