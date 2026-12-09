package patch

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

const (
	// ticketGrace is how long past the deadline (or now, when no deadline is
	// set) a ticket stays valid, so a device that was offline over the deadline
	// can still install what it staged.
	ticketGrace = 14 * 24 * time.Hour
	// maxTicketLife caps NotAfter relative to issue time, however far away the
	// deadline is.
	maxTicketLife = 45 * 24 * time.Hour
)

// manifestPackage rebuilds the manifest.Package the server approved from the
// catalog row. The agent installs exactly this, bound to the signed sha/size.
func manifestPackage(p Package) manifest.Package {
	return manifest.Package{
		PackageID:       p.PackageID,
		Title:           p.Title,
		Vendor:          p.Vendor,
		Kind:            p.Kind,
		Version:         p.Version,
		KB:              p.KB,
		ProductCode:     p.ProductCode,
		Severity:        p.Severity,
		ReleaseDate:     p.ReleaseDate,
		Supersedes:      p.Supersedes,
		Applicability:   p.Applicability,
		File:            manifest.FileRef{Name: p.FileName, Size: p.Size, SHA256: p.SHA256},
		SourceURL:       p.SourceURL,
		VendorSignature: p.VendorSignature,
		PackageName:     p.PackageName,
		Prerequisites:   p.Prerequisites,
		ExpectedUBR:     p.ExpectedUBR,
		Exe:             p.Exe,
		Archive:         p.Archive,
		Portable:        p.Portable,
		Msix:            p.Msix,
		Driver:          p.Driver,
		Firmware:        p.Firmware,
		Feature:         p.Feature,
		Repair:          p.Repair,
		Native:          p.Native,
	}
}

// ticketNotAfter is max(deadline, now) + 14d, capped at now + 45d.
func ticketNotAfter(now time.Time, deadline *time.Time) time.Time {
	base := now
	if deadline != nil && deadline.After(base) {
		base = *deadline
	}
	na := base.Add(ticketGrace)
	if limit := now.Add(maxTicketLife); na.After(limit) {
		na = limit
	}
	return na.UTC()
}

// buildTicket assembles the unsigned PatchTicket from catalog and deployment
// rows. Pure (no DB, no signing) so the fail-safe rules are unit-testable:
// it refuses unless the package is approved (a revoked package may only be
// rolled back) and the deployment is active, and unless somebody approved.
func buildTicket(now time.Time, tenantID, deviceID uuid.UUID, d Deployment, p Package,
	approvals []Approval, keyID string, restartAllowed bool) (protocol.PatchTicket, error) {

	op := d.Operation
	if op == "" {
		op = protocol.PatchOpInstall
	}
	if op != protocol.PatchOpInstall && op != protocol.PatchOpRollback && op != protocol.PatchOpRepair {
		return protocol.PatchTicket{}, errf(ErrInvalid, "unknown operation %q", op)
	}
	if d.State != "active" {
		return protocol.PatchTicket{}, errf(ErrForbidden, "deployment %s is %s, not active", d.DeploymentID, d.State)
	}
	if d.PackageID != p.PackageID {
		return protocol.PatchTicket{}, errf(ErrInvalid, "deployment %s is for package %s, not %s", d.DeploymentID, d.PackageID, p.PackageID)
	}
	switch {
	case p.State == "approved":
	case p.State == "revoked" && op == protocol.PatchOpRollback:
	default:
		return protocol.PatchTicket{}, errf(ErrForbidden, "package %s is %s; refusing to issue a %s ticket", p.PackageID, p.State, op)
	}
	if len(approvals) == 0 {
		return protocol.PatchTicket{}, errf(ErrForbidden, "package %s has no recorded approval", p.PackageID)
	}
	if p.Kind == manifest.KindNative {
		// No payload: the signed package binds the source, name and pinned
		// version, which must still be well formed.
		if err := manifest.ValidateNative(manifestPackage(p)); err != nil {
			return protocol.PatchTicket{}, errf(ErrInvalid, "native package %s: %v", p.PackageID, err)
		}
	} else if p.SHA256 == "" || p.Size <= 0 {
		return protocol.PatchTicket{}, errf(ErrInvalid, "package %s has no recorded content hash/size", p.PackageID)
	}

	var deadline *time.Time
	if d.Deadline != "" {
		dl, err := time.Parse(time.RFC3339, d.Deadline)
		if err != nil {
			return protocol.PatchTicket{}, errf(ErrInvalid, "deployment deadline: %v", err)
		}
		dl = dl.UTC()
		deadline = &dl
	}

	pkgJSON, err := json.Marshal(manifestPackage(p))
	if err != nil {
		return protocol.PatchTicket{}, err
	}
	refs := make([]protocol.ApprovalRef, 0, len(approvals))
	for _, a := range approvals {
		refs = append(refs, protocol.ApprovalRef{By: a.By, At: a.At})
	}
	hcs := make([]protocol.HealthCheck, 0, len(d.HealthChecks))
	for _, c := range d.HealthChecks {
		hcs = append(hcs, protocol.HealthCheck{Type: c.Type, Name: c.Name})
	}
	now = now.UTC()
	tk := protocol.PatchTicket{
		V:            protocol.PatchTicketVersion,
		TicketID:     uuid.NewString(),
		TenantID:     tenantID.String(),
		DeviceID:     deviceID.String(),
		DeploymentID: d.DeploymentID,
		PackageID:    p.PackageID,
		Kind:         p.Kind,
		Operation:    op,
		SHA256:       p.SHA256,
		Size:         p.Size,
		FileName:     p.FileName,
		Package:      pkgJSON,
		ApprovalRefs: refs,
		KeepAppsOpen: d.KeepAppsOpen,
		HealthChecks: hcs,
		PreScript:    d.preScript,
		PostScript:   d.postScript,
		Policy: protocol.DeliveryPolicy{
			DeadlineAt:       deadline,
			WindowStart:      d.WindowStart,
			WindowEnd:        d.WindowEnd,
			WindowDays:       d.WindowDays,
			WindowTimezone:   d.WindowTZ,
			RebootPolicy:     d.RebootPolicy,
			IgnoreWindows:    d.IgnoreWindows,
			AdminOnly:        d.AdminOnly,
			BandwidthKbps:    d.BandwidthKbps,
			DeferStepMinutes: d.DeferStepMinutes,
			PolicyRev:        d.PolicyRev,
			RestartAllowed:   restartAllowed,
			RestartForbidden: !restartAllowed,
		},
		IssuedAt: now,
		NotAfter: ticketNotAfter(now, deadline),
		KeyID:    keyID,
	}
	return tk, nil
}

// shapeTicketForAgent drops every ticket field an agent built from main does
// not know. Those agents decode with DisallowUnknownFields, so one extra
// field makes them refuse the ticket and the fleet stops patching. A lenient
// agent has said, on its sync, that it accepts unknown fields. The version
// string is not used: releases from main are already numbered past 0.10.1.
//
// A repair cannot be expressed in the old shape, so it is not signed. The
// assignment stays pending until that device runs an agent that accepts it.
// An old agent treats the maintenance window as UTC and does not see a
// restart prohibition; those apply once it checks in as lenient.
func shapeTicketForAgent(tk protocol.PatchTicket, lenient bool) (protocol.PatchTicket, error) {
	if lenient {
		return tk, nil
	}
	if tk.Operation == protocol.PatchOpRepair {
		return protocol.PatchTicket{}, errf(ErrForbidden, "this device's agent cannot take a repair ticket")
	}
	if tk.Kind == manifest.KindNative {
		return protocol.PatchTicket{}, errf(ErrForbidden, "this device's agent cannot install native-source packages")
	}
	if tk.PreScript != nil || tk.PostScript != nil {
		// Dropping the scripts would install without the pre-install
		// check the approver asked for. Wait for an agent that takes them.
		return protocol.PatchTicket{}, errf(ErrForbidden, "this device's agent cannot run pre/post-install scripts")
	}
	tk.Kind = ""
	tk.KeepAppsOpen = false
	tk.HealthChecks = nil
	tk.Policy.WindowDays = nil
	tk.Policy.WindowTimezone = ""
	tk.Policy.RestartAllowed = false
	tk.Policy.RestartForbidden = false
	return tk, nil
}

var errNoTicketSigner = errors.New("patch: no signing key loaded")
