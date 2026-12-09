// Package enrollment turns an enrollment token and a certificate request into a
// device identity, and turns a presented client certificate back into one.
//
// It sits between the HTTP layer and the store so that the ordering rules here
// -- consume the token before doing any work, record the certificate before
// returning it -- are testable without a network.
package enrollment

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/licensing"
	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrRejected is returned to unauthenticated callers for every failure that
	// is their fault. The specifics go to the audit log, not to the client:
	// enrollment is reachable by anyone who can route to the control plane.
	ErrRejected = errors.New("enrollment: rejected")

	// ErrDeviceQuota is a valid enrolment refused because the workspace has
	// as many devices as its quota allows (store.QuotaError, 0534). Its
	// message names the limit.
	ErrDeviceQuota = errors.New("enrollment: device quota reached")

	// The four ways an agent's certificate fails to authenticate it. This list
	// is the whole set: anything not here is accepted.
	//
	// Quarantine is deliberately absent. A quarantined device authenticates
	// normally and keeps enforcing the policy it last received -- quarantine is
	// an alert that a machine has gone silent, not an enforcement action, and
	// the reasoning is with the sweep that applies it in
	// internal/server/maintenance/quarantine.go. A sentinel here would read as
	// a control this product does not have.
	ErrNoClientCert    = errors.New("enrollment: no client certificate presented")
	ErrUnknownCA       = errors.New("enrollment: certificate was not issued by a known authority")
	ErrCertNotRecorded = errors.New("enrollment: certificate is not recognised")
	ErrCertRevoked     = errors.New("enrollment: certificate has been revoked")
)

// Clock is injectable so that expiry, renewal, and quarantine windows can be
// tested without sleeping.
type Clock func() time.Time

type Service struct {
	db     *store.DB
	sealer pki.Sealer
	now    Clock

	// onCACreated fires when a tenant's issuing CA is minted. The mTLS listener
	// subscribes so its issuer index picks up the new tenant immediately;
	// without it, the first agent of a new tenant enrols successfully and then
	// cannot connect until the index's cache happens to expire.
	onCACreated func(tenantID uuid.UUID)

	// signingKeys may be nil; enrollment then omits the pinned bundle key.
	signingKeys SigningKeyProvider

	// patchKeys may be nil; enrollment then omits the pinned patch keys.
	patchKeys PatchKeyProvider

	// seats may be nil, which enrolls without limit. See SeatChecker.
	seats SeatChecker

	reg *metrics.Registry
}

// New builds the enrollment service. The registry is required for the reason
// given on ingest.New: `dssone_enrollments_total` was a declared metric name that
// nothing incremented, and an optional setter is how that happens again.
func New(db *store.DB, sealer pki.Sealer, now Clock, reg *metrics.Registry) *Service {
	if now == nil {
		now = time.Now
	}
	if reg == nil {
		panic("enrollment: a metrics registry is required; pass metrics.New() in tests")
	}
	s := &Service{db: db, sealer: sealer, now: now, reg: reg}
	// At zero from process start, for the reason given in ingest.New: a PromQL
	// comparison against an absent series matches nothing, so an alert on a
	// deployment where nothing has ever enrolled would never fire.
	for _, outcome := range []string{"enrolled", "rejected", "error"} {
		s.countBy(outcome, 0)
	}
	return s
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

// PatchKeyProvider supplies the deployment's patch signing public keys an agent
// pins at enrollment to verify signed patch tickets. Separate from
// SigningKeyProvider so patch trust and policy trust never share a key. Nil
// means enrollment delivers none (no patch plane).
type PatchKeyProvider interface {
	PatchPublicKeys(ctx context.Context) ([][]byte, error)
}

func (s *Service) SetPatchKeyProvider(p PatchKeyProvider) { s.patchKeys = p }

// SeatChecker decides whether a machine may take a licence seat. Narrow, and
// held as an interface, so this package knows nothing about licence documents:
// enrollment's job is to ask, not to interpret the answer.
//
// Nil means unlicensed, which is the multi-tenant service and every development
// build, and enrolls without limit.
type SeatChecker interface {
	CheckEnrollment(ctx context.Context, tenantID uuid.UUID, machineID string) error
}

func (s *Service) SetSeatChecker(c SeatChecker) { s.seats = c }

// --- Enrollment -----------------------------------------------------------

type Request struct {
	Token        string
	MachineID    string
	Hostname     string
	OS           string
	OSVersion    string
	AgentVersion string
	CSR          []byte
	// Instance: a VDI desktop or cloud instance (PRD 32); nil otherwise.
	Instance *protocol.Instance
}

type Result struct {
	DeviceID       uuid.UUID
	TenantID       uuid.UUID
	CertificateDER []byte
	CACertDER      []byte
	// SigningPublicKey is the bundle-verification key the agent pins. Empty
	// when no signing key provider is configured.
	SigningPublicKey []byte
	// PatchSigningKeys are the patch-ticket verification keys the agent pins.
	// Empty when no patch key provider is configured. Enrollment only; renewal
	// never re-delivers them.
	PatchSigningKeys [][]byte
	// PatchKeySeq is the patch-key rotation sequence PatchSigningKeys reflect.
	PatchKeySeq   int64
	NotAfter      time.Time
	BundleVersion int64
	ServerTime    time.Time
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
//
// The counter is taken here rather than at each return, so a path added later
// is instrumented by construction. Three outcomes, not two: "the fleet is being
// turned away" and "our database is not answering" are the same silence from
// outside and want different people woken up.
func (s *Service) Enroll(ctx context.Context, req Request) (*Result, error) {
	res, err := s.enroll(ctx, req)
	switch {
	case err == nil:
		s.count("enrolled")
	case errors.Is(err, ErrRejected):
		s.count("rejected")
	default:
		s.count("error")
	}
	return res, err
}

// count records one enrollment outcome. No tenant label, per the rule in the
// metrics package.
func (s *Service) count(outcome string) { s.countBy(outcome, 1) }

func (s *Service) countBy(outcome string, delta float64) {
	s.reg.Counter(metrics.EnrollTotal, "Device enrollment attempts, by outcome.",
		map[string]string{"outcome": outcome}, delta)
}

func (s *Service) enroll(ctx context.Context, req Request) (*Result, error) {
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

	// The licence. Checked here, after the request is known to be well formed
	// and before a device row exists, because the seat is consumed by the row.
	//
	// The token use has already been spent by then -- redeeming first is the
	// ordering rule at the top of this function and it is not worth weakening to
	// save a token use. A refusal here is an operator-visible condition they fix
	// once, not something an attacker can provoke: an unusable token is rejected
	// before this point.
	//
	// A machine id already enrolled here is admitted regardless; see
	// internal/server/licensing for why.
	if s.seats != nil {
		switch err := s.seats.CheckEnrollment(ctx, redemption.TenantID, req.MachineID); {
		case errors.Is(err, licensing.ErrRefused):
			// Audited with the cause, answered with the same opaque rejection as
			// everything else. An agent that could distinguish "no seats" from
			// "bad token" is an agent that can count the fleet.
			s.auditRejection(ctx, redemption.TenantID, req, err)
			return nil, ErrRejected
		case err != nil:
			// Not a refusal -- the seat check could not be made. That is a 500
			// and a retry, never a rejection: a database blip must not read as
			// an unlicensed fleet and start turning endpoints away.
			return nil, fmt.Errorf("enrollment: seat check: %w", err)
		}
	}

	// Upsert on (tenant, machine_id): a reinstalled agent lands on its existing
	// device row rather than consuming a second licence seat.
	//
	// This does mean a token holder can rebind an existing machine id and
	// supersede that device's certificates. That is a real capability, and it
	// is why tokens are short-lived, use-capped, revocable, and audited. A
	// device group can be configured to require renewal instead of
	// re-enrollment once agent-side attestation exists.
	groupID := redemption.DeviceGroupID
	if groupID == nil && len(redemption.DeviceGroupIDs) > 0 {
		g := redemption.DeviceGroupIDs[0]
		groupID = &g
	}
	device, err := s.db.EnrollDevice(ctx, store.Device{
		TenantID:      redemption.TenantID,
		DeviceGroupID: groupID,
		MachineID:     req.MachineID,
		Hostname:      req.Hostname,
		OS:            req.OS,
		OSVersion:     req.OSVersion,
		AgentVersion:  req.AgentVersion,
		InstanceKind:  instanceKind(req.Instance),
		InstancePool:  instancePool(req.Instance),
		NonPersistent: req.Instance != nil && req.Instance.NonPersistent && instanceKind(req.Instance) == protocol.InstanceVDI,
	})
	if errors.Is(err, store.ErrDeviceRetired) {
		// The stolen-laptop case, arriving with a valid token. Audited loudly and
		// answered with the same opaque rejection as everything else: telling the
		// caller "that machine is retired" confirms the machine id is known and
		// that somebody is watching, which is information for the wrong person.
		s.auditRejection(ctx, redemption.TenantID, req, err)
		return nil, ErrRejected
	}
	if qe := (*store.QuotaError)(nil); errors.As(err, &qe) {
		// The workspace is at its device quota (0534). Unlike the cases
		// above, saying so tells a caller nothing it should not know: it
		// holds a valid token for this workspace, and an installer that
		// only said "rejected" would send an administrator hunting.
		s.auditRejection(ctx, redemption.TenantID, req, err)
		return nil, fmt.Errorf("%w: %s", ErrDeviceQuota, qe.Error())
	}
	if err != nil {
		return nil, fmt.Errorf("enrollment: register device: %w", err)
	}

	issued, ca, err := s.issue(ctx, redemption.TenantID, device.ID, csr, now, nil)
	if err != nil {
		return nil, err
	}
	s.db.ApplyDevicePatchScope(ctx, redemption.TenantID, device.ID, req.Hostname, req.OS, req.OSVersion, req.AgentVersion, redemption.Site, redemption.DeviceGroupIDs)

	s.audit(ctx, redemption.TenantID, "device.enroll", device.ID.String(), map[string]any{
		"machine_id": req.MachineID,
		"hostname":   req.Hostname,
		"os":         req.OS,
		"serial":     issued.Serial,
		"token_id":   redemption.TokenID.String(),
	})

	// The rotation sequence is read BEFORE the keys. A rotation that lands in
	// between then yields keys that are newer than the sequence, so the device
	// re-applies one document harmlessly; the reverse order could hand out old
	// keys with a new sequence and the device would skip the document that adds
	// the current key.
	patchKeySeq := s.patchKeySeq(ctx)
	return &Result{
		DeviceID:         device.ID,
		TenantID:         redemption.TenantID,
		CertificateDER:   issued.DER,
		CACertDER:        ca.Certificate,
		SigningPublicKey: s.signingPublicKey(ctx, redemption.TenantID),
		PatchSigningKeys: s.patchSigningKeys(ctx),
		PatchKeySeq:      patchKeySeq,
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

// patchSigningKeys is best-effort for the same reason signingPublicKey is: a
// failure here must not fail an enrollment that has consumed a token. The cost
// is that this device cannot verify, and so will refuse, patch installs until it
// re-enrolls (fail-safe).
func (s *Service) patchSigningKeys(ctx context.Context) [][]byte {
	if s.patchKeys == nil {
		return nil
	}
	keys, err := s.patchKeys.PatchPublicKeys(ctx)
	if err != nil {
		return nil
	}
	return keys
}

// PatchKeySeqProvider is optionally implemented by the PatchKeyProvider: the
// sequence of the latest patch-key rotation the delivered keys already reflect.
// It is asserted at call time so existing providers and mocks keep compiling.
type PatchKeySeqProvider interface {
	CurrentKeySeq(ctx context.Context) int64
}

func (s *Service) patchKeySeq(ctx context.Context) int64 {
	if p, ok := s.patchKeys.(PatchKeySeqProvider); ok {
		return p.CurrentKeySeq(ctx)
	}
	return 0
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

	issued, ca, err := s.issue(ctx, device.TenantID, device.DeviceID, csr, now, nil)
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

// Recover issues a fresh certificate to a device whose own has expired.
//
// chain is the expired certificate and the tenant CA that issued it, already
// verified as a chain by the caller as of the time the certificate was valid:
// the TLS handshake cannot do that for an expired certificate, which is the
// reason this path exists. Nothing here trusts the certificate beyond that. It
// must be one this server recorded, it must not have been revoked or replaced
// (renewing supersedes the previous certificate, so a stale one cannot be
// replayed), and the request must be signed by its private key. It does not
// matter how long ago it expired.
//
// Recovery does not itself retire the old certificate. The answer can be lost
// on its way back, and a device that never saw it has to be able to ask again;
// the device's next renewal supersedes everything, the old certificate
// included. Until then the old key can recover again, which is no more than it
// could do a moment ago.
//
// Every refusal is the same error to the caller, who learns nothing about
// which check failed; the reason goes in the error text for the server log.
func (s *Service) Recover(ctx context.Context, chain []*x509.Certificate, csrDER, proof []byte) (*Result, error) {
	if len(chain) < 2 {
		return nil, fmt.Errorf("%w: no issuing authority in the chain", ErrRejected)
	}
	leaf, anchor := chain[0], chain[len(chain)-1]

	caRecord, err := s.db.CAByFingerprint(ctx, pki.Fingerprint(anchor))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: unknown authority", ErrRejected)
		}
		return nil, err
	}
	record, err := s.db.DeviceCertByFingerprint(ctx, caRecord.TenantID, pki.Fingerprint(leaf))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: certificate was not issued here", ErrRejected)
		}
		return nil, err
	}
	if record.RevokedAt != nil {
		return nil, fmt.Errorf("%w: certificate was revoked or replaced", ErrRejected)
	}

	// There is deliberately no limit on how long ago the certificate expired. A
	// device does not lose its place because it was switched off: a laptop on
	// long leave or in a cupboard comes back and recovers, however long that
	// was. What ends a device is an administrator revoking or retiring it, which
	// is the check above, not the passage of time.
	now := s.now()
	if now.Before(record.NotBefore) {
		return nil, fmt.Errorf("%w: certificate is not valid yet", ErrRejected)
	}

	// Possession of the old key is the credential, as it is for renewal -- but
	// here nothing in the handshake showed it, so it is shown in the request.
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(pub, protocol.RecoveryDigest(leaf.Raw, csrDER), proof) {
		return nil, fmt.Errorf("%w: proof of key possession failed", ErrRejected)
	}

	csr, err := pki.ParseCSR(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	issued, ca, err := s.issue(ctx, record.TenantID, record.DeviceID, csr, now, pki.Fingerprint(leaf))
	if err != nil {
		return nil, err
	}

	s.audit(ctx, record.TenantID, "device.certificate.recover", record.DeviceID.String(), map[string]any{
		"serial":          issued.Serial,
		"previous_serial": record.SerialNumber,
		"expired_for":     now.Sub(record.NotAfter).Round(time.Minute).String(),
	})

	return &Result{
		DeviceID:       record.DeviceID,
		TenantID:       record.TenantID,
		CertificateDER: issued.DER,
		CACertDER:      ca.Certificate,
		NotAfter:       issued.NotAfter,
		ServerTime:     now,
	}, nil
}

// issue signs a certificate for the device and records it. replaces is nil for
// the ordinary case, which supersedes every certificate the device holds; for a
// recovery it names the certificate the request was proved with, and nothing is
// superseded (see store.InsertRecoveredCertificate).
func (s *Service) issue(ctx context.Context, tenantID, deviceID uuid.UUID,
	csr *x509.CertificateRequest, now time.Time, replaces []byte) (*pki.IssuedCert, store.TenantCA, error) {

	record, err := s.EnsureCA(ctx, tenantID)
	if err != nil {
		return nil, store.TenantCA{}, err
	}
	ca, err := pki.LoadCA(ctx, record.Certificate, record.PrivateKey, s.sealer)
	if err != nil {
		return nil, store.TenantCA{}, fmt.Errorf("enrollment: load tenant ca: %w", err)
	}

	issued, err := ca.IssueDeviceCert(csr, pki.DeviceIdentity{
		TenantID: tenantID, DeviceID: deviceID,
	}, now)
	if err != nil {
		return nil, store.TenantCA{}, fmt.Errorf("enrollment: issue certificate: %w", err)
	}

	row := store.DeviceCertificate{
		TenantID:     tenantID,
		DeviceID:     deviceID,
		CAID:         record.ID,
		SerialNumber: issued.Serial,
		Fingerprint:  issued.Fingerprint,
		NotBefore:    issued.NotBefore,
		NotAfter:     issued.NotAfter,
	}
	if replaces != nil {
		_, err = s.db.InsertRecoveredCertificate(ctx, row, replaces)
	} else {
		_, err = s.db.InsertDeviceCertificate(ctx, row, true)
	}
	if err != nil {
		if errors.Is(err, store.ErrRecoveryBasisRevoked) {
			return nil, store.TenantCA{}, fmt.Errorf("%w: certificate was revoked or replaced", ErrRejected)
		}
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
	certDER, sealedKey, err := ca.Seal(ctx, s.sealer)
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
	return s.AuthenticateChain(ctx, state.VerifiedChains[0])
}

// AuthenticateChain is Authenticate for a chain the caller verified itself,
// leaf first and trust anchor last.
//
// The agent listener needs this form: it verifies client certificates in
// VerifyPeerCertificate against the issuing tenant's CA alone, so crypto/tls
// records no VerifiedChains for it to hand over. The rules are the ones
// Authenticate documents, and the anchor is still the only thing that decides
// the tenant.
func (s *Service) AuthenticateChain(ctx context.Context, chain []*x509.Certificate) (tenancy.Device, error) {
	if len(chain) == 0 {
		return tenancy.Device{}, ErrNoClientCert
	}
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

// TrustedCACerts returns every tenant CA the mTLS listener should accept a
// client certificate from. The listener indexes them by subject rather than
// pooling them, so that a handshake names none of them (agentapi.TLSConfig).
//
// Retired CAs are included while they still have time left, so a rotation does
// not lock out every device that has not renewed yet.
func (s *Service) TrustedCACerts(ctx context.Context) ([]*x509.Certificate, error) {
	records, err := s.db.TrustedCAs(ctx, s.now())
	if err != nil {
		return nil, err
	}

	certs := make([]*x509.Certificate, 0, len(records))
	for _, r := range records {
		cert, err := x509.ParseCertificate(r.Certificate)
		if err != nil {
			// One unreadable row must not take down authentication for every
			// other tenant.
			continue
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// TrustedCAPool is TrustedCACerts as an x509.CertPool.
func (s *Service) TrustedCAPool(ctx context.Context) (*x509.CertPool, error) {
	certs, err := s.TrustedCACerts(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool, nil
}

// --- Tokens ---------------------------------------------------------------

// CreateToken generates an enrollment token and stores only its hash.
//
// The plaintext is returned here and never again.
// CreateToken mints an enrollment token.
//
// actorEmail names the administrator doing it. The token row has carried
// CreatedBy since 0003; the audit entry carried neither, so the log recorded
// that a token was minted and not by whom -- and that token is the credential
// that lets a new machine join the fleet. Found by building the page that reads
// the log, which showed the entry attributed to "system".
func (s *Service) CreateToken(ctx context.Context, t store.EnrollmentToken, actorEmail string) (string, store.EnrollmentToken, error) {
	plaintext, hash, err := pki.NewEnrollmentToken()
	if err != nil {
		return "", store.EnrollmentToken{}, err
	}

	saved, err := s.db.CreateEnrollmentToken(ctx, t, hash)
	if err != nil {
		return "", store.EnrollmentToken{}, err
	}

	s.auditBy(ctx, t.TenantID, saved.CreatedBy, actorEmail,
		"enrollment_token.create", saved.ID.String(), map[string]any{
			"label":      saved.Label,
			"max_uses":   saved.MaxUses,
			"expires_at": saved.ExpiresAt.Format(time.RFC3339),
			"token":      pki.RedactToken(plaintext, pki.TokenPrefix),
		})

	return plaintext, saved, nil
}

// --- Audit ----------------------------------------------------------------

func (s *Service) audit(ctx context.Context, tenantID uuid.UUID, action, targetID string, detail map[string]any) {
	s.auditBy(ctx, tenantID, nil, "", action, targetID, detail)
}

// auditBy is audit for the actions a person performs.
//
// The distinction matters and reading the log is what made it visible. Most of
// what this service records genuinely has no actor -- an agent enrols itself,
// and inventing a name there would put somebody against an act they did not
// perform. Minting an enrolment token is not one of those: it is an
// administrator handing out the credential that lets a new machine join the
// fleet, and "who issued the token this unknown laptop used" is exactly the
// question the log exists to answer. It recorded that a token was created and
// not by whom.
//
// The email is stored rather than joined at read time on purpose: it is a
// snapshot of who this was when it happened, and a later rename must not
// rewrite history.
func (s *Service) auditBy(ctx context.Context, tenantID uuid.UUID, actorID *uuid.UUID, actorEmail, action, targetID string, detail map[string]any) {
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
		ActorID:    actorID,
		ActorEmail: actorEmail,
		Action:     action,
		TargetType: auditTargetType(action),
		TargetID:   targetID,
		Detail:     body,
	}); err != nil {
		_ = err
	}
}

// auditTargetType names what an action is about: a token's own acts are about
// the token, not a device (the console links "device" targets to a device
// page, which a token id is not).
func auditTargetType(action string) string {
	if strings.HasPrefix(action, "enrollment_token.") {
		return "enrollment_token"
	}
	return "device"
}

func (s *Service) auditRejection(ctx context.Context, tenantID uuid.UUID, req Request, cause error) {
	s.audit(ctx, tenantID, "device.enroll.rejected", req.MachineID, map[string]any{
		"machine_id": req.MachineID,
		"hostname":   req.Hostname,
		"reason":     cause.Error(),
	})
}

// instanceKind is the stored kind for a request: only the known kinds, so an
// agent cannot invent one that the schema would refuse mid-enrolment.
func instanceKind(in *protocol.Instance) string {
	if in == nil {
		return ""
	}
	switch in.Kind {
	case protocol.InstanceVDI, protocol.InstanceCloud:
		return in.Kind
	}
	return ""
}

// instancePool is the VDI pool, trimmed to what the schema holds.
func instancePool(in *protocol.Instance) string {
	if instanceKind(in) != protocol.InstanceVDI {
		return ""
	}
	p := strings.TrimSpace(in.Pool)
	if r := []rune(p); len(r) > 100 {
		p = string(r[:100])
	}
	return p
}
