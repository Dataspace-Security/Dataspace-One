// Package exceptions is the server half of approved, time-boxed exceptions:
// turning an approval into something the device enforces, the signed
// per-device document that carries it there, and offline one-time codes for a
// device that cannot reach the server.
//
// # Delivery
//
// A grant loosens enforcement on one device, so it is never folded into a
// policy bundle (which is compiled for a whole group, and whose overrides may
// only tighten). Each device fetches its own document, signed with the tenant
// key it pinned at enrolment (protocol.ExceptionGrants), on a slow poll and at
// once when its approval poll sees an exception decided. See the protocol
// package for the trade-off against re-signing every scope's bundle.
//
// # Offline codes
//
// One random key per tenant, sealed under the deployment key; each device's
// code key is derived from it and delivered only to that device, inside its
// signed document. A code is derived from the device key, the policy, a
// per-device sequence number and the expiry, and never stored. See
// internal/exceptioncode for the scheme and its security reasoning.
package exceptions

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/exceptioncode"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// ErrNotConfigured means the deployment has no key encryption key, so
// nothing can be signed or sealed.
var ErrNotConfigured = errors.New("exceptions: this deployment has no key encryption key")

// KeySource is the tenant's bundle signing key: the key agents pin at
// enrolment. bundle.Service satisfies it.
type KeySource interface {
	EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error)
}

// cacheTTL bounds how long an opened key stays in memory; every device's poll
// would otherwise unseal two keys.
const cacheTTL = 5 * time.Minute

type cachedSigner struct {
	public  string
	key     *pki.SigningKey
	expires time.Time
}

type cachedKey struct {
	key     []byte
	expires time.Time
}

// Service is the exceptions workflow.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	keys   KeySource
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	signers map[uuid.UUID]cachedSigner
	codes   map[uuid.UUID]cachedKey
}

// New builds the service. log may be nil.
func New(db *store.DB, sealer pki.Sealer, keys KeySource, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		db: db, sealer: sealer, keys: keys, log: log, now: time.Now,
		signers: map[uuid.UUID]cachedSigner{}, codes: map[uuid.UUID]cachedKey{},
	}
}

// SetClock replaces the service's clock. Tests only.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Ready reports whether the service can sign and seal.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.keys != nil }

// Approve grants an exception request: the decision and the grant in one
// transaction. See store.ApproveException.
func (s *Service) Approve(ctx context.Context, tenantID uuid.UUID, in store.ApproveExceptionInput) (store.ApprovalRequest, *store.ExceptionGrant, error) {
	return s.db.ApproveException(ctx, tenantID, in, s.now().UTC())
}

// Code is an offline code just issued. Code is shown to the administrator
// once and is in nothing else this returns, logs or audits.
type Code struct {
	Code       string    `json:"code"`
	GrantID    uuid.UUID `json:"grant_id"`
	PolicyID   uuid.UUID `json:"policy_id"`
	PolicyName string    `json:"policy_name"`
	Duration   string    `json:"duration"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// ErrUnknownPolicy means the policy named does not exist in the tenant.
var ErrUnknownPolicy = errors.New("exceptions: no such policy")

// ErrBadDuration means the time box is not one offered.
var ErrBadDuration = errors.New("exceptions: duration must be 1h, 1d or 1w")

// GenerateCode issues an offline code for one device, policy and time box.
// The caller has checked permission and audits the issue (never the code).
func (s *Service) GenerateCode(ctx context.Context, tenantID, deviceID, policyID, by uuid.UUID, duration string) (Code, error) {
	if !s.Ready() {
		return Code{}, ErrNotConfigured
	}
	d, ok := store.ExceptionDuration(duration)
	if !ok {
		return Code{}, ErrBadDuration
	}
	pol, err := s.db.GetPolicy(ctx, tenantID, policyID)
	if err != nil {
		return Code{}, ErrUnknownPolicy
	}
	key, err := s.codeKey(ctx, tenantID)
	if err != nil {
		return Code{}, err
	}
	expires := exceptioncode.ExpiryFor(s.now().UTC(), d)
	g, err := s.db.CreateOfflineCodeGrant(ctx, tenantID, store.OfflineCodeGrant{
		DeviceID: deviceID, PolicyID: policyID, PolicyName: pol.Name, Duration: duration,
		ExpiresAt: expires, CreatedBy: by,
	}, s.now().UTC())
	if err != nil {
		return Code{}, err
	}
	devKey := exceptioncode.DeviceKey(key, deviceID.String())
	return Code{
		Code:    exceptioncode.Mint(devKey, deviceID.String(), policyID.String(), *g.CodeSeq, expires),
		GrantID: g.ID, PolicyID: policyID, PolicyName: pol.Name, Duration: duration, ExpiresAt: expires,
	}, nil
}

// DocumentFor builds and signs one device's exceptions document, or returns
// nil when the device already holds the current one (held is the Seq it has).
func (s *Service) DocumentFor(ctx context.Context, tenantID, deviceID uuid.UUID, held int64) (*protocol.SignedExceptionGrants, error) {
	if !s.Ready() {
		return nil, ErrNotConfigured
	}
	now := s.now().UTC()
	doc, err := s.db.ExceptionDocumentFor(ctx, tenantID, deviceID, now)
	if err != nil {
		return nil, err
	}
	if held > 0 && held == doc.Seq {
		return nil, nil
	}
	key, err := s.codeKey(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := protocol.ExceptionGrants{
		TenantID: tenantID.String(), DeviceID: deviceID.String(),
		Seq: doc.Seq, IssuedAt: now,
		Grants:  []protocol.ExceptionGrant{},
		CodeKey: exceptioncode.DeviceKey(key, deviceID.String()),
	}
	for _, g := range doc.Grants {
		pg := protocol.ExceptionGrant{
			ID: "exception:" + g.ID.String(), PolicyID: g.PolicyID.String(), PolicyName: g.PolicyName,
			Expires: g.ExpiresAt, Once: g.Once,
		}
		if g.ApprovalID != nil {
			pg.ApprovalID = g.ApprovalID.String()
		}
		if g.ActorUser != "" {
			pg.Users = []string{g.ActorUser}
		}
		if g.Destination != "" {
			pg.Domains = []string{g.Destination}
		}
		if g.Channel != "" {
			pg.Channels = []string{g.Channel}
		}
		if g.Operation != "" {
			pg.Operations = []string{g.Operation}
		}
		out.Grants = append(out.Grants, pg)
	}
	for _, g := range doc.RevokedCodes {
		out.RevokedCodes = append(out.RevokedCodes, protocol.RevokedCode{Seq: int(*g.CodeSeq), Expires: g.ExpiresAt})
	}
	for _, d := range doc.Decisions {
		status := protocol.ApprovalStatusDenied
		if d.Status == store.ApprovalApproved {
			status = protocol.ApprovalStatusApproved
		}
		out.Decisions = append(out.Decisions, protocol.ExceptionDecision{
			ApprovalID: d.ApprovalID.String(), Status: status, PolicyName: d.PolicyName,
			Note: d.Note, Expires: d.Expires, DecidedAt: d.DecidedAt,
		})
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	signed, err := protocol.SignExceptionGrants(out, signer.Sign)
	if err != nil {
		return nil, err
	}
	return &signed, nil
}

// codeKey returns the tenant's offline-code key, creating it on first use.
func (s *Service) codeKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	now := s.now()
	s.mu.Lock()
	if c, ok := s.codes[tenantID]; ok && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()

	sealed, err := s.db.ExceptionCodeKey(ctx, tenantID)
	if errors.Is(err, store.ErrNoExceptionCodeKey) {
		fresh := make([]byte, exceptioncode.KeySize)
		if _, err := rand.Read(fresh); err != nil {
			return nil, fmt.Errorf("exceptions: generate key: %w", err)
		}
		mine, err := s.sealer.Seal(ctx, fresh)
		if err != nil {
			return nil, fmt.Errorf("exceptions: seal key: %w", err)
		}
		sealed, err = s.db.EnsureExceptionCodeKey(ctx, tenantID, mine)
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	key, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return nil, fmt.Errorf("exceptions: open code key: %w", err)
	}
	if len(key) != exceptioncode.KeySize {
		return nil, errors.New("exceptions: stored code key has the wrong length")
	}
	s.mu.Lock()
	s.codes[tenantID] = cachedKey{key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}

// signer loads the tenant's active bundle signing key, through the cache. The
// public key is part of the cache key, so a signing-key rotation is picked up
// on the next read.
func (s *Service) signer(ctx context.Context, tenantID uuid.UUID) (*pki.SigningKey, error) {
	rec, err := s.keys.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("exceptions: signing key: %w", err)
	}
	now := s.now()
	s.mu.Lock()
	if c, ok := s.signers[tenantID]; ok && c.public == string(rec.PublicKey) && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()
	key, err := pki.LoadSigningKey(ctx, rec.PublicKey, rec.PrivateKey, s.sealer)
	if err != nil {
		return nil, fmt.Errorf("exceptions: load signing key: %w", err)
	}
	s.mu.Lock()
	s.signers[tenantID] = cachedSigner{public: string(rec.PublicKey), key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}
