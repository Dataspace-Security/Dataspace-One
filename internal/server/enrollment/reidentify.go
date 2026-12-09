package enrollment

import (
	"context"
	"errors"
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Reidentify gives a cloned machine its own device (PRD 32).
//
// original is the device whose certificate the caller presented over mTLS:
// the copy holds it because the VM or disk was copied after enrolment. The
// request describes the copy -- its own machine id, hostname, a fresh CSR --
// and gets back a new device in the original's tenant, group and mode, linked
// to the original so the console can say where it came from. The original is
// untouched and keeps its certificate.
//
// What a certificate can do with this is bounded: only a machine id other
// than the original's, the licence seat check enrolment applies, a retired
// machine id refused, store.MaxClonesPerDay per original, every split
// audited. Holding the certificate already let the caller act as the
// original; this lets it become a separate, visible, countable device instead.
func (s *Service) Reidentify(ctx context.Context, original tenancy.Device, req Request) (*Result, error) {
	res, err := s.reidentify(ctx, original, req)
	switch {
	case err == nil:
		s.count("reidentified")
	case errors.Is(err, ErrRejected):
		s.count("rejected")
	default:
		s.count("error")
	}
	return res, err
}

func (s *Service) reidentify(ctx context.Context, original tenancy.Device, req Request) (*Result, error) {
	now := s.now()
	tenantID := original.TenantID
	csr, err := pki.ParseCSR(req.CSR)
	if err != nil || req.MachineID == "" || req.Hostname == "" || req.OS == "" {
		s.auditRejection(ctx, tenantID, req, errors.New("incomplete re-identification request"))
		return nil, ErrRejected
	}
	if s.seats != nil {
		switch err := s.seats.CheckEnrollment(ctx, tenantID, req.MachineID); {
		case errors.Is(err, licensing.ErrRefused):
			s.auditRejection(ctx, tenantID, req, err)
			return nil, ErrRejected
		case err != nil:
			return nil, fmt.Errorf("enrollment: seat check: %w", err)
		}
	}

	device, err := s.db.CloneDevice(ctx, tenantID, original.DeviceID, store.CloneRequest{
		MachineID: req.MachineID, Hostname: req.Hostname, OS: req.OS,
		OSVersion: req.OSVersion, AgentVersion: req.AgentVersion,
	}, now)
	switch {
	case errors.Is(err, store.ErrDeviceRetired), errors.Is(err, store.ErrNotAClone), errors.Is(err, store.ErrCloneLimit):
		s.auditRejection(ctx, tenantID, req, fmt.Errorf("re-identify from %s: %w", original.DeviceID, err))
		return nil, ErrRejected
	case err != nil:
		return nil, fmt.Errorf("enrollment: clone device: %w", err)
	}

	issued, ca, err := s.issue(ctx, tenantID, device.ID, csr, now, nil)
	if err != nil {
		return nil, err
	}
	s.db.ApplyDevicePatchScope(ctx, tenantID, device.ID, req.Hostname, req.OS, req.OSVersion, req.AgentVersion, "", nil)

	s.audit(ctx, tenantID, "device.clone_reidentified", device.ID.String(), map[string]any{
		"cloned_from": original.DeviceID.String(),
		"machine_id":  req.MachineID,
		"hostname":    req.Hostname,
		"os":          req.OS,
		"serial":      issued.Serial,
	})

	patchKeySeq := s.patchKeySeq(ctx)
	return &Result{
		DeviceID:         device.ID,
		TenantID:         tenantID,
		CertificateDER:   issued.DER,
		CACertDER:        ca.Certificate,
		SigningPublicKey: s.signingPublicKey(ctx, tenantID),
		PatchSigningKeys: s.patchSigningKeys(ctx),
		PatchKeySeq:      patchKeySeq,
		NotAfter:         issued.NotAfter,
		BundleVersion:    device.BundleVersion,
		ServerTime:       now,
	}, nil
}
