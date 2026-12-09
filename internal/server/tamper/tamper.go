// Package tamper is the server half of agent tamper protection: the per-device
// uninstall code, the signed settings document every agent verifies before it
// applies, the tamper reports agents file, and the switch that rotates every
// agent secret in a tenant at once.
//
// # What is a secret here, and where it lives
//
// The lesson of the 2024 AnyDesk and ScreenConnect breaches is that one
// central store of connection secrets is one breach away from every endpoint.
// So:
//
//   - device private keys never leave the device: enrolment and renewal take a
//     CSR (internal/agent/client), and this server keeps certificates only;
//   - no uninstall code is stored: one random key per tenant, sealed under the
//     deployment key, derives every device's code on demand, and agents hold
//     a salted verifier, never the code (internal/uninstallcode);
//   - what the server tells an agent about protecting itself is signed with
//     the tenant key the agent pinned at enrolment, so an impostor answering
//     for the server cannot switch protection off.
//
// RotateTx is the switch: a new uninstall key and generation (every old code
// stops working as each device checks in), and every certificate issued before
// the rotation renewed on the device's next heartbeat.
package tamper

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/uninstallcode"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNotConfigured means the tenant has never configured Security controls,
// so there is no uninstall code to reveal.
var ErrNotConfigured = errors.New("tamper: tamper protection has never been configured for this workspace")

// ErrUnknownKind means an agent filed a report of a kind the server does not
// know.
var ErrUnknownKind = errors.New("tamper: unknown report kind")

// KeySource is the tenant's bundle signing key: the key agents pin at
// enrolment. bundle.Service satisfies it.
type KeySource interface {
	EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error)
}

// cacheTTL bounds how long an opened key is kept in memory. Every heartbeat
// that needs a new settings document would otherwise unseal two keys -- a KMS
// round trip each with an envelope sealer -- and a rotation sends a new
// document to the whole fleet within a heartbeat interval.
const cacheTTL = 5 * time.Minute

type cachedSigner struct {
	public  string
	key     *pki.SigningKey
	expires time.Time
}

type keyID struct {
	tenant     uuid.UUID
	generation int
}

type cachedKey struct {
	key     []byte
	expires time.Time
}

// Service is the tamper-protection workflow.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	keys   KeySource
	notify *notify.Service
	log    *slog.Logger
	now    func() time.Time

	mu      sync.Mutex
	signers map[uuid.UUID]cachedSigner
	// ukeys is keyed by generation as well as tenant, so a rotation on another
	// replica is never answered from a stale entry here: the new generation
	// simply misses.
	ukeys map[keyID]cachedKey
}

// New builds the service. notifier and log may be nil.
func New(db *store.DB, sealer pki.Sealer, keys KeySource, notifier *notify.Service, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		db: db, sealer: sealer, keys: keys, notify: notifier, log: log, now: time.Now,
		signers: map[uuid.UUID]cachedSigner{}, ukeys: map[keyID]cachedKey{},
	}
}

// Ready reports whether the service can sign and derive. A deployment with no
// key encryption key cannot.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.keys != nil }

// NewSealedKey generates a fresh uninstall key and seals it.
func (s *Service) NewSealedKey(ctx context.Context) ([]byte, error) {
	key := make([]byte, uninstallcode.KeySize)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("tamper: generate key: %w", err)
	}
	sealed, err := s.sealer.Seal(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("tamper: seal key: %w", err)
	}
	return sealed, nil
}

// SetTamperProtection switches protection for a tenant. The first time, it
// also creates the tenant's uninstall key.
func (s *Service) SetTamperProtection(ctx context.Context, tenantID uuid.UUID, on bool, by *uuid.UUID) (store.AgentSecurity, error) {
	if !s.Ready() {
		return store.AgentSecurity{}, errors.New("tamper: no key encryption key is configured")
	}
	var sealed []byte
	cur, err := s.db.GetAgentSecurity(ctx, tenantID)
	if err != nil {
		return store.AgentSecurity{}, err
	}
	if !cur.Configured {
		if sealed, err = s.NewSealedKey(ctx); err != nil {
			return store.AgentSecurity{}, err
		}
	}
	return s.db.SetTamperProtection(ctx, tenantID, on, sealed, by)
}

// RotateTx rotates every agent secret in the tenant inside the caller's
// transaction. See the package comment.
func (s *Service) RotateTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, by *uuid.UUID) (store.AgentSecurity, error) {
	if !s.Ready() {
		return store.AgentSecurity{}, errors.New("tamper: no key encryption key is configured")
	}
	sealed, err := s.NewSealedKey(ctx)
	if err != nil {
		return store.AgentSecurity{}, err
	}
	return store.RotateAgentSecretsTx(ctx, tx, tenantID, sealed, by, s.now())
}

// RotateScopeTx rotates one kind of agent secret (gaps-p8, GC5): every one
// (store.RotateAll, or ""), only the uninstall codes, or only the device
// certificates. A certificate-only rotation needs the workspace's agent
// security row to exist already (store.ErrAgentSecurityUnset otherwise).
func (s *Service) RotateScopeTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, scope string, by *uuid.UUID) (store.AgentSecurity, error) {
	switch scope {
	case "", store.RotateAll:
		return s.RotateTx(ctx, tx, tenantID, by)
	case store.RotateCertificates:
		if !s.Ready() {
			return store.AgentSecurity{}, errors.New("tamper: no key encryption key is configured")
		}
		return store.RotateAgentCertificatesTx(ctx, tx, s.now(), by)
	case store.RotateCodes:
		if !s.Ready() {
			return store.AgentSecurity{}, errors.New("tamper: no key encryption key is configured")
		}
		sealed, err := s.NewSealedKey(ctx)
		if err != nil {
			return store.AgentSecurity{}, err
		}
		return store.RotateAgentCodesTx(ctx, tx, sealed, s.now(), by)
	}
	return store.AgentSecurity{}, fmt.Errorf("tamper: unknown rotation scope %q", scope)
}

// Revealed is a device's uninstall code and what it is good for.
type Revealed struct {
	Code string `json:"code"`
	// Generation is the generation of this code; CurrentGeneration the
	// tenant's. They differ when the device has not checked in since the last
	// rotation, in which case the code shown is the one it still accepts.
	Generation        int `json:"generation"`
	CurrentGeneration int `json:"current_generation"`
	// DeviceGeneration is what the device last reported holding; 0 if it has
	// never reported one.
	DeviceGeneration int    `json:"device_generation"`
	Note             string `json:"note,omitempty"`
}

// RevealCode derives a device's uninstall code. The caller has checked the
// principal's permission and audits the reveal; this neither stores nor logs
// the code.
func (s *Service) RevealCode(ctx context.Context, tenantID, deviceID uuid.UUID) (Revealed, error) {
	if !s.Ready() {
		return Revealed{}, errors.New("tamper: no key encryption key is configured")
	}
	keys, err := s.db.AgentSecurityKeysFor(ctx, tenantID)
	if errors.Is(err, store.ErrAgentSecurityUnset) {
		return Revealed{}, ErrNotConfigured
	}
	if err != nil {
		return Revealed{}, err
	}
	state, _, err := s.db.DeviceAgentStateFor(ctx, tenantID, deviceID)
	if err != nil {
		return Revealed{}, err
	}

	out := Revealed{Generation: keys.Generation, CurrentGeneration: keys.Generation, DeviceGeneration: state.CodeGeneration}
	sealed := keys.Current
	switch {
	case state.CodeGeneration == keys.Generation-1 && keys.Previous != nil:
		// The device has not picked up the rotation; it accepts only the code
		// it holds a verifier for. Showing that one is the escape for a machine
		// that is off the network or retired.
		out.Generation, sealed = keys.Generation-1, keys.Previous
		out.Note = "This device has not checked in since secrets were rotated, so it still expects " +
			"its previous code. Once it checks in, only the new code works."
	case state.CodeGeneration != 0 && state.CodeGeneration < keys.Generation-1:
		out.Note = "This device has missed more than one rotation. Its old code can no longer be shown; " +
			"it accepts this code after it next checks in."
	}
	key, err := s.openKey(ctx, tenantID, out.Generation, sealed)
	if err != nil {
		return Revealed{}, err
	}
	out.Code = uninstallcode.Derive(key, deviceID.String(), out.Generation)
	return out, nil
}

// HeartbeatAnswer is what the heartbeat adds to its response.
type HeartbeatAnswer struct {
	Settings *protocol.SignedAgentSettings
	// RenewCertificate is set for a device still presenting a certificate
	// issued before the tenant's last rotation.
	RenewCertificate bool
}

// Heartbeat records what the device said about its settings and integrity,
// raises a tamper notice on the transition, and answers with a new signed
// settings document when the device's is out of date.
//
// A failure here must not fail the heartbeat: the kill switch rides on the
// same response, and losing it to a settings fault would be worse than
// sending no settings this time. The caller logs and carries on.
func (s *Service) Heartbeat(ctx context.Context, device tenancy.Device, hb protocol.Heartbeat) (HeartbeatAnswer, error) {
	var ans HeartbeatAnswer
	if s == nil || s.db == nil {
		return ans, nil
	}
	reported := store.DeviceAgentState{
		TamperProtected: hb.Health.TamperProtected,
		TamperDetected:  hb.Health.TamperDetected,
		TamperReason:    hb.Health.TamperReason,
	}
	if hb.Settings != nil {
		reported.SettingsSeq = hb.Settings.Seq
		reported.CodeGeneration = hb.Settings.Generation
	}
	now := s.now()
	sec, err := s.db.AgentHeartbeat(ctx, device.TenantID, device.DeviceID, device.CertSerial, reported, now)
	if err != nil {
		return ans, err
	}

	// Told once, on the transition: a device that stays tampered with
	// heartbeats every minute, and a notice a minute is one nobody reads.
	if sec.NewlyTampered {
		kind := hb.Health.TamperKind
		if kind != protocol.TamperServiceChanged {
			kind = protocol.TamperConfigChanged
		}
		if _, err := s.Report(ctx, device, protocol.TamperReport{
			Kind: kind, Detail: hb.Health.TamperReason, OccurredAt: now,
		}); err != nil {
			s.log.Warn("tamper: record report failed", "err", err, "device_id", device.DeviceID)
		}
	}
	if !sec.Configured {
		return ans, nil
	}
	if cut := sec.CertCutoff(); cut != nil && sec.CertIssuedAt != nil && sec.CertIssuedAt.Before(*cut) {
		ans.RenewCertificate = true
	}
	// An agent that does not send its settings state predates signed settings
	// and would ignore a document; sending one costs a signature for nothing.
	if hb.Settings == nil || hb.Settings.Seq >= sec.Version || !s.Ready() {
		return ans, nil
	}
	signed, err := s.SettingsFor(ctx, device.TenantID, device.DeviceID, sec.AgentSecurity, hb.Settings.Pinned)
	if err != nil {
		return ans, err
	}
	ans.Settings = &signed
	return ans, nil
}

// SettingsFor builds and signs one device's settings document.
func (s *Service) SettingsFor(ctx context.Context, tenantID, deviceID uuid.UUID, sec store.AgentSecurity, pinned protocol.PinnedSettings) (protocol.SignedAgentSettings, error) {
	keys, err := s.db.AgentSecurityKeysFor(ctx, tenantID)
	if err != nil {
		return protocol.SignedAgentSettings{}, err
	}
	// Read together with sec, but a rotation may land between the two reads;
	// keys is the later one, so it wins, and its generation goes in the
	// document whatever sec said.
	key, err := s.openKey(ctx, tenantID, keys.Generation, keys.Current)
	if err != nil {
		return protocol.SignedAgentSettings{}, err
	}
	verifier, err := uninstallcode.NewVerifier(deviceID.String(), keys.Generation,
		uninstallcode.Derive(key, deviceID.String(), keys.Generation))
	if err != nil {
		return protocol.SignedAgentSettings{}, err
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return protocol.SignedAgentSettings{}, err
	}
	return protocol.SignAgentSettings(protocol.AgentSettings{
		TenantID:         tenantID.String(),
		DeviceID:         deviceID.String(),
		Seq:              sec.Version,
		IssuedAt:         s.now().UTC(),
		TamperProtection: sec.TamperProtection,
		Uninstall:        &verifier,
		Pinned:           pinned,
	}, signer.Sign)
}

// Report records a tamper event an agent filed, audits it, and tells
// administrators about every kind except a coded uninstall, which is the
// legitimate path and is audited only.
func (s *Service) Report(ctx context.Context, device tenancy.Device, r protocol.TamperReport) (store.TamperReport, error) {
	if !protocol.TamperReportKind(r.Kind) {
		return store.TamperReport{}, ErrUnknownKind
	}
	at := r.OccurredAt
	now := s.now()
	// The agent's clock is not trusted for anything but display, and a report
	// dated in the future would sort above everything else for ever.
	if at.IsZero() || at.After(now.Add(5*time.Minute)) {
		at = now
	}
	var gen *int
	if r.Generation > 0 {
		g := r.Generation
		gen = &g
	}
	rec, err := s.db.InsertTamperReport(ctx, device.TenantID, store.TamperReport{
		DeviceID: device.DeviceID, Kind: r.Kind, Detail: r.Detail, Generation: gen, OccurredAt: at,
	})
	if err != nil {
		return store.TamperReport{}, err
	}
	s.raise(ctx, device.TenantID, device.DeviceID, rec.Hostname, r.Kind, r.Detail, r.Kind != protocol.TamperUninstallAuthorized)
	return rec, nil
}

// raise audits a tamper event and, when tell is set, notifies.
func (s *Service) raise(ctx context.Context, tenantID, deviceID uuid.UUID, hostname, kind, detail string, tell bool) {
	if hostname == "" {
		if _, h, err := s.db.DeviceRetiredAt(ctx, tenantID, deviceID); err == nil {
			hostname = h
		}
	}
	body, _ := json.Marshal(map[string]any{"kind": kind, "detail": detail, "hostname": hostname})
	// No actor: the device did this, and putting a person against it would be
	// a claim the log cannot back.
	if _, err := s.db.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenantID, OccurredAt: s.now(), Action: "device.tamper." + kind,
		TargetType: "device", TargetID: deviceID.String(), Detail: body,
	}); err != nil {
		s.log.Warn("tamper: audit failed", "err", err, "device_id", deviceID)
	}
	if !tell {
		return
	}
	title, text := Describe(kind, hostname, detail)
	s.notify.Emit(ctx, tenantID, notify.AgentTamper, notify.Payload{
		Title: title, Body: text, Link: "/devices?device=" + deviceID.String(),
	})
	s.log.Warn("agent tamper reported", "tenant", tenantID, "device_id", deviceID, "kind", kind)
}

// Describe is the notice for one kind of report.
func Describe(kind, hostname, detail string) (title, body string) {
	who := hostname
	if who == "" {
		who = "A device"
	}
	switch kind {
	case protocol.TamperUninstallRefused:
		title = "Agent removal refused on " + who
		body = who + ": someone tried to uninstall the agent without a valid uninstall code. The agent refused and is still running."
	case protocol.TamperUninstallAuthorized:
		title = "Agent removed with its code on " + who
		body = who + ": the agent was uninstalled with a valid uninstall code."
	case protocol.TamperSessionHelper:
		title = "Clipboard protection interrupted on " + who
		body = who + ": the clipboard helper (dssone-session) was not running in a signed-in person's session, so their copies were not checked. The agent restarts it."
	case protocol.TamperServiceChanged:
		title = "Agent service tampered with on " + who
		body = who + ": the agent's service protection was removed or changed. The agent put it back."
	default:
		title = "Agent tampering on " + who
		body = who + ": the agent's configuration was changed without a signature. The agent refused the change."
	}
	if detail != "" {
		body += " (" + detail + ")"
	}
	return title, body
}

// openKey unseals an uninstall key, through the cache.
func (s *Service) openKey(ctx context.Context, tenantID uuid.UUID, generation int, sealed []byte) ([]byte, error) {
	id := keyID{tenantID, generation}
	now := s.now()
	s.mu.Lock()
	if c, ok := s.ukeys[id]; ok && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()
	key, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return nil, fmt.Errorf("tamper: open uninstall key: %w", err)
	}
	if len(key) != uninstallcode.KeySize {
		return nil, errors.New("tamper: stored uninstall key has the wrong length")
	}
	s.mu.Lock()
	s.ukeys[id] = cachedKey{key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}

// signer loads the tenant's active bundle signing key, through the cache. The
// public key is part of the cache key, so a signing-key rotation is picked up
// on the next read rather than after the TTL.
func (s *Service) signer(ctx context.Context, tenantID uuid.UUID) (*pki.SigningKey, error) {
	rec, err := s.keys.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("tamper: signing key: %w", err)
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
		return nil, fmt.Errorf("tamper: load signing key: %w", err)
	}
	s.mu.Lock()
	s.signers[tenantID] = cachedSigner{public: string(rec.PublicKey), key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}
