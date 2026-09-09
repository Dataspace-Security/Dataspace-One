// Package enrollment turns an enrollment token and a certificate request into a
// device identity, and turns a presented client certificate back into one.
//
// It sits between the HTTP layer and the store so that the ordering rules here
// -- consume the token before doing any work, record the certificate before
// returning it -- are testable without a network.
package enrollment

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dlp/internal/server/pki"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/dataspace-security/dlp/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrRejected is returned to unauthenticated callers for every failure that
	// is their fault. The specifics go to the audit log, not to the client:
	// enrollment is reachable by anyone who can route to the control plane.
	ErrRejected = errors.New("enrollment: rejected")

	ErrNoClientCert     = errors.New("enrollment: no client certificate presented")
	ErrUnknownCA        = errors.New("enrollment: certificate was not issued by a known authority")
	ErrCertNotRecorded  = errors.New("enrollment: certificate is not recognised")
	ErrCertRevoked      = errors.New("enrollment: certificate has been revoked")
	ErrDeviceQuarantine = errors.New("enrollment: device is quarantined")
)

// Clock is injectable so that expiry, renewal, and quarantine windows can be
// tested without sleeping.
type Clock func() time.Time

type Service struct {
	db     *store.DB
	sealer pki.Sealer
	now    Clock

	// onCACreated fires when a tenant's issuing CA is minted. The mTLS listener
	// subscribes so its client-CA pool picks up the new tenant immediately;
	// without it, the first agent of a new tenant enrols successfully and then
	// cannot connect until the pool's cache happens to expire.
	onCACreated func(tenantID uuid.UUID)

	// signingKeys may be nil; enrollment then omits the pinned bundle key.
	signingKeys SigningKeyProvider
}

func New(db *store.DB, sealer pki.Sealer, now Clock) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{db: db, sealer: sealer, now: now}
}

// OnCACreated registers a callback invoked after a new tenant CA is stored.
func (s *Service) OnCACreated(fn func(tenantID uuid.UUID)) { s.onCACreated = fn }

// SigningKeyProvider supplies the bundle-signing public key an agent pins at
// enrollment. Kept as a narrow interface so this package does not depend on
// policy distribution; if it is unset, enrollment simply omits the key.
type SigningKeyProvider interface {
	PublicKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error)
}

func (s *Service) SetSigningKeyProvider(p SigningKeyProvider) { s.signingKeys = p }

// --- Enrollment -----------------------------------------------------------

type Request struct {
	Token        string
	MachineID    string
	Hostname     string
	OS           string
	OSVersion    string
	AgentVersion string
	CSR          []byte
}

type Result struct {
	DeviceID       uuid.UUID
	TenantID       uuid.UUID
	CertificateDER []byte
	CACertDER      []byte
	// SigningPublicKey is the bundle-verification key the agent pins. Empty
	// when no signing key provider is configured.
	SigningPublicKey []byte
	NotAfter         time.Time
	BundleVersion    int64
	ServerTime       time.Time
}

// Enroll redeems a token and issues the device its first certificate.
//
// Order matters and is the point of this function:
//
//  1. Redeem the token first. It is a single atomic UPDATE, so a use is
//     consumed before any work happens -- an attacker cannot burn CPU on
//     certificate issuance by replaying a spent token.
//  2. Validate the request before touching the device row, so a malformed CSR
//     cannot create or rebind a device.
//  3. Record the certificate before returning it. Authentication requires a
//     recorded row, so a crash between signing and recording leaves a
//     certificate that does not work, rather than one that works and is
//     invisible to revocation.
func (s *Service) Enroll(ctx context.Context, req Request) (*Result, error) {
	now := s.now()

	redemption, err := s.db.RedeemEnrollmentToken(ctx, pki.HashEnrollmentToken(req.Token), now)
	if err != nil {
		if errors.Is(err, store.ErrTokenNotUsable) {
			return nil, ErrRejected
		}
		return nil, err
	}

	csr, err := pki.ParseCSR(req.CSR)
	if err != nil {
		s.auditRejection(ctx, redemption.TenantID, req, err)
		return nil, ErrRejected
	}
	if req.MachineID == "" || req.Hostname == "" || req.OS == "" {
		s.auditRejection(ctx, redemption.TenantID, req, errors.New("incomplete enrollment request"))
		return nil, ErrRejected
	}

	// Upsert on (tenant, machine_id): a reinstalled agent lands on its existing
	// device row rather than consuming a second licence seat.
	//
	// This does mean a token holder can rebind an existing machine id and
	// supersede that device's certificates. That is a real capability, and it
	// is why tokens are short-lived, use-capped, revocable, and audited. A
	// device group can be configured to require renewal instead of
	// re-enrollment once agent-side attestation exists.
	device, err := s.db.EnrollDevice(ctx, store.Device{
		TenantID:      redemption.TenantID,
		DeviceGroupID: redemption.DeviceGroupID,
		MachineID:     req.MachineID,
		Hostname:      req.Hostname,
		OS:            req.OS,
		OSVersion:     req.OSVersion,
		AgentVersion:  req.AgentVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("enrollment: register device: %w", err)
	}

	issued, ca, err := s.issue(ctx, redemption.TenantID, device.ID, csr, now, true)
	if err != nil {
		return nil, err
	}

	s.audit(ctx, redemption.TenantID, "device.enroll", device.ID.String(), map[string]any{
		"machine_id": req.MachineID,
		"hostname":   req.Hostname,
		"os":         req.OS,
		"serial":     issued.Serial,
		"token_id":   redemption.TokenID.String(),
	})

	return &Result{
		DeviceID:         device.ID,
		TenantID:         redemption.TenantID,
		CertificateDER:   issued.DER,
		CACertDER:        ca.Certificate,
		SigningPublicKey: s.signingPublicKey(ctx, redemption.TenantID),
		NotAfter:         issued.NotAfter,
		BundleVersion:    device.BundleVersion,
		ServerTime:       now,
	}, nil
}

// signingPublicKey is best-effort. Failing to fetch it must not fail an
// enrollment that has already consumed a token and issued a certificate; the
// agent asks again on its next policy request.
func (s *Service) signingPublicKey(ctx context.Context, tenantID uuid.UUID) []byte {
	if s.signingKeys == nil {
		return nil
	}
	key, err := s.signingKeys.PublicKey(ctx, tenantID)
	if err != nil {
		return nil
	}
	return key
}

// Renew issues a fresh certificate to an already-authenticated device.
//
// The device proves possession of its current key by completing the mTLS
// handshake, so no enrollment token is involved and none is consumed. This is
// what keeps a fleet running without operators re-distributing tokens monthly.
func (s *Service) Renew(ctx context.Context, device tenancy.Device, csrDER []byte) (*Result, error) {
	now := s.now()

	csr, err := pki.ParseCSR(csrDER)
	if err != nil {
		return nil, ErrRejected
	}

	issued, ca, err := s.issue(ctx, device.TenantID, device.DeviceID, csr, now, true)
	if err != nil {
		return nil, err
	}

	s.audit(ctx, device.TenantID, "device.certificate.renew", device.DeviceID.String(), map[string]any{
		"serial":          issued.Serial,
		"previous_serial": device.CertSerial,
	})

	return &Result{
		DeviceID:       device.DeviceID,
		TenantID:       device.TenantID,
		CertificateDER: issued.DER,
		CACertDER:      ca.Certificate,
		NotAfter:       issued.NotAfter,
		ServerTime:     now,
	}, nil
}

func (s *Service) issue(ctx context.Context, tenantID, deviceID uuid.UUID,
	csr *x509.CertificateRequest, now time.Time, supersede bool) (*pki.IssuedCert, store.TenantCA, error) {

	record, err := s.EnsureCA(ctx, tenantID)
	if err != nil {
		return nil, store.TenantCA{}, err
	}
	ca, err := pki.LoadCA(record.Certificate, record.PrivateKey, s.sealer)
	if err != nil {
		return nil, store.TenantCA{}, fmt.Errorf("enrollment: load tenant ca: %w", err)
	}

	issued, err := ca.IssueDeviceCert(csr, pki.DeviceIdentity{
		TenantID: tenantID, DeviceID: deviceID,
	}, now)
	if err != nil {
		return nil, store.TenantCA{}, fmt.Errorf("enrollment: issue certificate: %w", err)
	}

	if _, err := s.db.InsertDeviceCertificate(ctx, store.DeviceCertificate{
		TenantID:     tenantID,
		DeviceID:     deviceID,
		CAID:         record.ID,
		SerialNumber: issued.Serial,
		Fingerprint:  issued.Fingerprint,
		NotBefore:    issued.NotBefore,
		NotAfter:     issued.NotAfter,
	}, supersede); err != nil {
		return nil, store.TenantCA{}, err
	}

	return issued, record, nil
}

// EnsureCA returns the tenant's issuing CA, generating one on first use.
func (s *Service) EnsureCA(ctx context.Context, tenantID uuid.UUID) (store.TenantCA, error) {
	record, err := s.db.ActiveCA(ctx, tenantID)
	if err == nil {
		return record, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return store.TenantCA{}, fmt.Errorf("enrollment: read tenant ca: %w", err)
	}

	now := s.now()
	commonName := "Dataspace DLP Issuing CA " + tenantID.String()
	ca, err := pki.NewCA(commonName, now)
	if err != nil {
		return store.TenantCA{}, err
	}
	certDER, sealedKey, err := ca.Seal(s.sealer)
	if err != nil {
		return store.TenantCA{}, err
	}

	record, err = s.db.InsertCA(ctx, store.TenantCA{
		TenantID:    tenantID,
		CommonName:  commonName,
		Certificate: certDER,
		PrivateKey:  sealedKey,
		Fingerprint: pki.Fingerprint(ca.Cert),
		NotBefore:   ca.Cert.NotBefore,
		NotAfter:    ca.Cert.NotAfter,
	})
	if err != nil {
		// A concurrent enrolment for a new tenant may have won the race against
		// the partial unique index. Its CA is as good as ours.
		if existing, readErr := s.db.ActiveCA(ctx, tenantID); readErr == nil {
			return existing, nil
		}
		return store.TenantCA{}, err
	}

	if s.onCACreated != nil {
		s.onCACreated(tenantID)
	}
	return record, nil
}

// --- Authentication -------------------------------------------------------

// Authenticate turns a completed TLS handshake into a device identity.
//
// The tenant comes from the trust anchor that verified the chain, never from
// anything inside the leaf certificate. The device likewise comes from the
// recorded row, not from the certificate's common name -- so a certificate
// whose subject says one thing and whose record says another authenticates as
// the record, and a certificate with no record does not authenticate at all.
func (s *Service) Authenticate(ctx context.Context, state *tls.ConnectionState) (tenancy.Device, error) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return tenancy.Device{}, ErrNoClientCert
	}

	chain := state.VerifiedChains[0]
	leaf := chain[0]
	anchor := chain[len(chain)-1]

	caRecord, err := s.db.CAByFingerprint(ctx, pki.Fingerprint(anchor))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tenancy.Device{}, ErrUnknownCA
		}
		return tenancy.Device{}, err
	}

	certRecord, err := s.db.DeviceCertByFingerprint(ctx, caRecord.TenantID, pki.Fingerprint(leaf))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tenancy.Device{}, ErrCertNotRecorded
		}
		return tenancy.Device{}, err
	}
	if certRecord.RevokedAt != nil {
		return tenancy.Device{}, ErrCertRevoked
	}

	// TLS already checked the leaf's validity window against the handshake
	// clock. Check it again against ours: the two can disagree, and this is the
	// clock that governs renewal and quarantine.
	now := s.now()
	if now.Before(certRecord.NotBefore) || now.After(certRecord.NotAfter) {
		return tenancy.Device{}, ErrCertNotRecorded
	}

	return tenancy.Device{
		TenantID:     certRecord.TenantID,
		DeviceID:     certRecord.DeviceID,
		CertNotAfter: certRecord.NotAfter,
		CertSerial:   certRecord.SerialNumber,
	}, nil
}

// TrustedCAPool builds the client-CA pool for the mTLS listener.
//
// Retired CAs are included while they still have time left, so a rotation does
// not lock out every device that has not renewed yet.
func (s *Service) TrustedCAPool(ctx context.Context) (*x509.CertPool, error) {
	records, err := s.db.TrustedCAs(ctx, s.now())
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	for _, r := range records {
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			// One unreadable row must not take down authentication for every
			// other tenant.
			continue
		}
		pool.AddCert(cert)
	}
	return pool, nil
}

// --- Tokens ---------------------------------------------------------------

// CreateToken generates an enrollment token and stores only its hash.
//
// The plaintext is returned here and never again.
func (s *Service) CreateToken(ctx context.Context, t store.EnrollmentToken) (string, store.EnrollmentToken, error) {
	plaintext, hash, err := pki.NewEnrollmentToken()
	if err != nil {
		return "", store.EnrollmentToken{}, err
	}

	saved, err := s.db.CreateEnrollmentToken(ctx, t, hash)
	if err != nil {
		return "", store.EnrollmentToken{}, err
	}

	s.audit(ctx, t.TenantID, "enrollment_token.create", saved.ID.String(), map[string]any{
		"label":      saved.Label,
		"max_uses":   saved.MaxUses,
		"expires_at": saved.ExpiresAt.Format(time.RFC3339),
		"token":      pki.RedactToken(plaintext),
	})

	return plaintext, saved, nil
}

// --- Audit ----------------------------------------------------------------

func (s *Service) audit(ctx context.Context, tenantID uuid.UUID, action, targetID string, detail map[string]any) {
	body, err := json.Marshal(detail)
	if err != nil {
		body = []byte("{}")
	}
	// Audit failure must not fail the operation it describes -- an agent that
	// cannot enrol because the audit write failed is a worse outcome than a
	// gap in the log, which the chain verification will surface anyway.
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID:   tenantID,
		OccurredAt: s.now(),
		Action:     action,
		TargetType: "device",
		TargetID:   targetID,
		Detail:     body,
	}); err != nil {
		_ = err
	}
}

func (s *Service) auditRejection(ctx context.Context, tenantID uuid.UUID, req Request, cause error) {
	s.audit(ctx, tenantID, "device.enroll.rejected", req.MachineID, map[string]any{
		"machine_id": req.MachineID,
		"hostname":   req.Hostname,
		"reason":     cause.Error(),
	})
}
